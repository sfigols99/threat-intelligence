"""Intelligence source status: freshness, run outcomes and sanitized errors."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from tests.helpers import AppFactory, ClientFactory, register_and_login
from tests.ingestion_helpers import FakeClock, FakeConnector, TransientError, make_item
from threat_intelligence.ingestion.engine import SyncOptions, source_lock, synchronize_source
from threat_intelligence.ingestion.models import (
    IngestionRun,
    IngestionSourceState,
    RunStatus,
    RunTrigger,
)

SOURCES = "/api/v1/intelligence/sources"


@pytest.fixture
def user(client: TestClient) -> TestClient:
    register_and_login(client, "analyst@example.com")
    return client


def _nvd(sources: list[dict[str, Any]]) -> dict[str, Any]:
    (source,) = [item for item in sources if item["source"] == "nvd"]
    return source


def _sync(
    engine: Engine,
    session_factory: sessionmaker[Session],
    connector: FakeConnector,
    now: datetime,
) -> None:
    synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=connector,
        options=SyncOptions(
            trigger=RunTrigger.SCHEDULED, initial_window=timedelta(days=30), budget_seconds=600
        ),
        clock=FakeClock(now),
    )


def test_never_synchronized_source_has_unknown_freshness(user: TestClient) -> None:
    source = _nvd(user.get(SOURCES).json())

    assert source["source"] == "nvd"
    assert source["enabled"] is False
    assert source["status"] == "never_run"
    assert source["freshness"] == "unknown"
    assert source["synced_through"] is None
    assert source["last_success_at"] is None
    assert source["record_count"] == 0
    assert source["last_run"] is None
    assert source["sync_interval_seconds"] == 7200
    assert source["stale_after_seconds"] == 14400
    assert "not endorsed or certified by the NVD" in source["attribution"]
    assert source["terms_url"].startswith("https://nvd.nist.gov/")


def test_enabled_flag_reflects_configuration(app_factory: AppFactory, engine: Engine) -> None:
    client = TestClient(app_factory(nvd_enabled=True), base_url="https://testserver")
    register_and_login(client, "analyst@example.com")

    assert _nvd(client.get(SOURCES).json())["enabled"] is True


def test_successful_sync_is_fresh_with_run_statistics(
    user: TestClient, engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    now = datetime.now(UTC)
    items = [make_item(f"CVE-2099-600{i}", last_modified=now - timedelta(days=1)) for i in range(3)]

    _sync(engine, session_factory, FakeConnector(records=items, page_size=2), now)

    source = _nvd(user.get(SOURCES).json())
    assert source["status"] == "succeeded"
    assert source["freshness"] == "fresh"
    assert source["record_count"] == 3
    assert source["consecutive_failures"] == 0
    assert datetime.fromisoformat(source["synced_through"]) == now
    run = source["last_run"]
    assert run["trigger"] == "scheduled"
    assert (run["pages_fetched"], run["records_processed"], run["records_created"]) == (2, 3, 3)
    assert (run["records_updated"], run["records_unchanged"], run["records_failed"]) == (0, 0, 0)
    assert run["duration_ms"] is not None
    assert run["error_code"] is None


def test_old_data_is_stale_and_failures_are_visible_but_sanitized(
    user: TestClient, engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    long_ago = datetime.now(UTC) - timedelta(days=2)
    items = [make_item("CVE-2099-7000", last_modified=long_ago - timedelta(hours=1))]
    _sync(engine, session_factory, FakeConnector(records=items), long_ago)

    failing = FakeConnector(records=items)

    def fail(_number: int, _window: object, _start: int) -> None:
        raise TransientError("HTTP 503 (after 5 attempts)")

    failing.before_fetch = fail
    _sync(engine, session_factory, failing, datetime.now(UTC))

    source = _nvd(user.get(SOURCES).json())
    assert source["status"] == "failed"
    assert source["freshness"] == "stale"
    assert source["consecutive_failures"] == 1
    # Earlier data stays available while the source fails.
    assert source["record_count"] == 1
    assert user.get("/api/v1/vulnerabilities/CVE-2099-7000").status_code == 200
    assert source["last_run"]["error_code"] == "source_unavailable"
    assert source["last_run"]["error_message"] == "HTTP 503 (after 5 attempts)"


def test_run_without_a_live_worker_is_reported_interrupted(
    user: TestClient, db: Session, engine: Engine
) -> None:
    db.add(
        IngestionRun(
            source="nvd",
            trigger="scheduled",
            status=RunStatus.RUNNING.value,
            started_at=datetime.now(UTC),
        )
    )
    db.commit()

    assert _nvd(user.get(SOURCES).json())["status"] == "interrupted"

    with source_lock(engine, "nvd"):
        assert _nvd(user.get(SOURCES).json())["status"] == "running"


def test_source_detail_lists_recent_runs_newest_first(user: TestClient, db: Session) -> None:
    base = datetime.now(UTC) - timedelta(hours=5)
    for hours, status in ((0, "failed"), (2, "succeeded")):
        db.add(
            IngestionRun(
                source="nvd",
                trigger="scheduled",
                status=status,
                started_at=base + timedelta(hours=hours),
                finished_at=base + timedelta(hours=hours, minutes=1),
                failure_samples=[{"record_id": "CVE-2099-0001", "reason": "invalid field id"}]
                if status == "failed"
                else None,
            )
        )
    db.add(IngestionSourceState(source="nvd", consecutive_failures=0))
    db.commit()

    body = user.get(f"{SOURCES}/nvd").json()

    assert [run["status"] for run in body["recent_runs"]] == ["succeeded", "failed"]
    assert body["recent_runs"][1]["failure_samples"] == [
        {"record_id": "CVE-2099-0001", "reason": "invalid field id"}
    ]
    assert body["last_run"]["status"] == "succeeded"


@pytest.mark.parametrize(("source", "status"), [("unknown", 404), ("NVD", 422), ("a" * 40, 422)])
def test_unknown_source_detail(user: TestClient, source: str, status: int) -> None:
    assert user.get(f"{SOURCES}/{source}").status_code == status


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", f"{SOURCES}/nvd"),
        ("POST", f"{SOURCES}/nvd/sync"),
        ("POST", "/api/v1/intelligence/sync"),
        ("PUT", f"{SOURCES}/nvd"),
        ("DELETE", f"{SOURCES}/nvd"),
    ],
)
def test_ingestion_cannot_be_triggered_over_http(
    client_factory: ClientFactory, method: str, path: str, db: Session
) -> None:
    user = client_factory()
    register_and_login(user, "analyst@example.com")

    response = user.request(method, path)

    assert response.status_code in {404, 405}
    assert db.query(IngestionRun).count() == 0
