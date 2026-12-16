"""Overview dashboard: metric definitions, unavailable data, coverage and per-user parts."""

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from tests.helpers import ClientFactory, register_and_login
from tests.ingestion_helpers import make_item
from tests.test_kev import catalog
from threat_intelligence.exploitation.domain import EpssRecord
from threat_intelligence.exploitation.store import upsert_epss_scores, upsert_kev_entry
from threat_intelligence.ingestion.models import IngestionRun, IngestionSourceState
from threat_intelligence.ingestion.sources.kev import normalize_entry
from threat_intelligence.ingestion.sources.nvd import normalize_item
from threat_intelligence.vulnerabilities.store import upsert_source_vulnerability

DASHBOARD = "/api/v1/dashboard"
NOW = datetime.now(UTC)


@pytest.fixture
def user(client: TestClient) -> TestClient:
    register_and_login(client, "analyst@example.com")
    return client


def _metrics(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {metric["key"]: metric for metric in body["metrics"]}


def _nvd_history(db: Session, days: int) -> None:
    """A completed NVD run whose first window started ``days`` ago."""
    db.add(
        IngestionRun(
            source="nvd",
            trigger="scheduled",
            status="succeeded",
            started_at=NOW,
            finished_at=NOW,
            window_start=NOW - timedelta(days=days),
            window_end=NOW,
            pages_fetched=1,
        )
    )
    db.add(IngestionSourceState(source="nvd", synced_through=NOW, consecutive_failures=0))


def _vulnerability(
    db: Session, cve_id: str, hours_ago: float, score: float | None, **kw: Any
) -> None:
    severity = None
    if score is not None:
        severity = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM"
    item = make_item(
        cve_id,
        published=NOW - timedelta(hours=hours_ago),
        last_modified=kw.pop("modified", NOW - timedelta(hours=hours_ago)),
        score=score,
        severity=severity,
        **kw,
    )
    upsert_source_vulnerability(db, normalize_item(item), NOW)


@pytest.fixture
def history(db: Session) -> None:
    _nvd_history(db, days=30)
    _vulnerability(
        db, "CVE-2099-0001", 2, 9.8, description="Remote code execution in Widget Server."
    )
    _vulnerability(db, "CVE-2099-0002", 30, 7.5)
    _vulnerability(db, "CVE-2099-0003", 24 * 5, None)
    _vulnerability(db, "CVE-2099-0004", 24 * 20, 5.0)
    # Published long ago, modified recently: an update, not a new publication.
    _vulnerability(db, "CVE-2099-0005", 24 * 25, 6.0, modified=NOW - timedelta(hours=1))
    db.commit()


def test_nothing_synchronized_means_unavailable_not_zero(user: TestClient) -> None:
    body = user.get(DASHBOARD).json()

    metrics = _metrics(body)
    for key in (
        "catalog_total",
        "published_24h",
        "published_7d",
        "critical_in_range",
        "kev_total",
        "kev_added_in_range",
        "epss_high_in_range",
        "watchlist_in_range",
    ):
        assert metrics[key]["value"] is None, key
        assert metrics[key]["status"] == "unavailable"
        assert metrics[key]["reason"]
        assert metrics[key]["definition"]
    assert body["trend"]["buckets"] == []
    assert body["severity_distribution"] is None
    assert body["coverage"]["catalog_since"] is None
    assert {source["source"] for source in body["sources"]} >= {"nvd", "cisa_kev", "epss"}


def test_publication_metrics_and_lists(user: TestClient, history: None) -> None:
    body = user.get(DASHBOARD, params={"range": "7d"}).json()

    metrics = _metrics(body)
    assert metrics["catalog_total"]["value"] == 5
    assert (metrics["published_24h"]["value"], metrics["published_24h"]["status"]) == (1, "ok")
    assert metrics["published_7d"]["value"] == 3
    assert metrics["critical_in_range"]["value"] == 1
    assert [v["canonical_id"] for v in body["recent_published"]] == [
        "CVE-2099-0001",
        "CVE-2099-0002",
        "CVE-2099-0003",
    ]
    assert [v["canonical_id"] for v in body["recent_updated"]] == ["CVE-2099-0005"]
    # Unknown severity is its own bucket, never folded into "none" or "low".
    assert body["severity_distribution"] == {
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 0,
        "none": 0,
        "unknown": 1,
    }
    buckets = body["trend"]["buckets"]
    assert body["trend"]["bucket"] == "day"
    assert 7 <= len(buckets) <= 8
    assert sum(bucket["total"] for bucket in buckets) == 3


def test_ranges_before_the_collected_history_are_partial(user: TestClient, history: None) -> None:
    body = user.get(DASHBOARD, params={"range": "90d"}).json()

    critical = _metrics(body)["critical_in_range"]
    assert critical["status"] == "partial"
    assert critical["value"] == 1
    totals = [bucket["total"] for bucket in body["trend"]["buckets"]]
    # Days before the 30-day history are unknown, not zero.
    assert totals[0] is None
    assert totals[-1] is not None
    assert sum(1 for total in totals if total is None) in range(58, 62)


def test_hourly_trend_for_24_hours(user: TestClient, history: None) -> None:
    body = user.get(DASHBOARD, params={"range": "24h"}).json()

    assert body["trend"]["bucket"] == "hour"
    assert 24 <= len(body["trend"]["buckets"]) <= 25
    assert sum(b["total"] for b in body["trend"]["buckets"]) == 1


def test_exploitation_metrics(user: TestClient, history: None, db: Session) -> None:
    entries = catalog()["vulnerabilities"]
    entries[0]["cveID"] = "CVE-2099-0001"
    entries[0]["dateAdded"] = NOW.date().isoformat()
    for entry in entries[1:]:
        entry["dateAdded"] = "2020-01-01"
    for entry in entries:
        upsert_kev_entry(db, normalize_entry(entry, "1"), NOW)
    db.add(IngestionSourceState(source="cisa_kev", synced_through=NOW, consecutive_failures=0))
    upsert_epss_scores(
        db, [EpssRecord("CVE-2099-0001", Decimal("0.5"), Decimal("0.99"), NOW.date())], NOW
    )
    db.add(IngestionSourceState(source="epss", synced_through=NOW, consecutive_failures=0))
    db.commit()

    body = user.get(DASHBOARD).json()

    metrics = _metrics(body)
    assert metrics["kev_total"]["value"] == 3
    assert metrics["kev_added_in_range"]["value"] == 1
    assert metrics["epss_high_in_range"]["value"] == 1
    assert body["recently_exploited"][0]["canonical_id"] == "CVE-2099-0001"
    assert body["recently_exploited"][0]["kev"] is not None


def test_watchlist_metric_is_per_user(client_factory: ClientFactory, history: None) -> None:
    alice, bob = client_factory(), client_factory()
    register_and_login(alice, "alice@example.com")
    register_and_login(bob, "bob@example.com")
    alice.post("/api/v1/watchlist", json={"kind": "keyword", "keyword": "widget server"})

    alice_body = alice.get(DASHBOARD).json()
    bob_body = bob.get(DASHBOARD).json()

    assert _metrics(alice_body)["watchlist_in_range"]["value"] == 1
    assert [v["canonical_id"] for v in alice_body["watchlist_matches"]] == ["CVE-2099-0001"]
    assert alice_body["recent_published"][0]["watchlist_match"] is True
    assert _metrics(bob_body)["watchlist_in_range"]["value"] is None
    assert bob_body["watchlist_matches"] is None
    assert bob_body["recent_published"][0]["watchlist_match"] is False


@pytest.mark.parametrize("params", [{"range": "1y"}, {"other": "x"}])
def test_invalid_dashboard_queries(user: TestClient, params: dict[str, str]) -> None:
    assert user.get(DASHBOARD, params=params).status_code == 422


def test_dashboard_requires_authentication(client: TestClient) -> None:
    assert client.get(DASHBOARD).status_code == 401
