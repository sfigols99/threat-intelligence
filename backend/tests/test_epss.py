"""FIRST EPSS: catalog-driven batching, validation, bulk storage and a multi-page run."""

import copy
import json
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx2
import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from tests.helpers import make_settings
from tests.ingestion_helpers import (
    NOW,
    FakeClock,
    FakeMonotonic,
    RecordingHandler,
    json_response,
    make_item,
)
from threat_intelligence.exploitation.domain import EpssRecord
from threat_intelligence.exploitation.models import EpssScore
from threat_intelligence.exploitation.store import upsert_epss_scores
from threat_intelligence.ingestion.connector import MalformedResponseError, SourcePage, SyncWindow
from threat_intelligence.ingestion.engine import SyncOptions, synchronize_source
from threat_intelligence.ingestion.http import MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.ingestion.models import IngestionSourceState, RunTrigger
from threat_intelligence.ingestion.sources import epss
from threat_intelligence.ingestion.sources.nvd import normalize_item
from threat_intelligence.ingestion.storage import store_epss_page
from threat_intelligence.vulnerabilities.store import upsert_source_vulnerability

FIXTURE = Path(__file__).parent / "fixtures" / "epss" / "response.json"
WINDOW = SyncWindow(NOW - timedelta(days=1), NOW)


def response(*scores: dict[str, Any]) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if scores:
        data["data"] = list(scores)
        data["total"] = len(scores)
    return copy.deepcopy(data)


def score(
    cve: str, value: str = "0.5", percentile: str = "0.9", day: str = "2099-03-01"
) -> dict[str, Any]:
    return {"cve": cve, "epss": value, "percentile": percentile, "date": day}


def _connector(handler: RecordingHandler, cve_ids: list[str]) -> epss.EpssConnector:
    clock = FakeMonotonic()
    return epss.create_epss_connector(
        make_settings(),
        None,  # type: ignore[arg-type]  # not used: cve_ids is given
        transport=httpx2.MockTransport(handler),
        retry=RetryPolicy(max_attempts=2, backoff_base=1.0),
        rate_limiter=MinIntervalRateLimiter(0, clock=clock, sleep=clock.sleep),
        sleep=clock.sleep,
        cve_ids=lambda: list(cve_ids),
    )


# --- Batching ----------------------------------------------------------------------------


def test_batches_are_bounded_by_count_and_query_length() -> None:
    ids = [f"CVE-2099-{n:05d}" for n in range(250)]
    assert len(epss.next_batch(ids, 0)) == epss.BATCH_SIZE
    assert epss.next_batch(ids, 240) == ids[240:]
    assert epss.next_batch(ids, 250) == []

    long_ids = [f"CVE-2099-{n:019d}" for n in range(100)]
    batch = epss.next_batch(long_ids, 0)
    assert len(",".join(batch)) <= epss.MAX_QUERY_CHARS
    assert 0 < len(batch) < 100


def test_requests_scores_for_catalog_cves_page_by_page() -> None:
    ids = [f"CVE-2099-{n:04d}" for n in range(1000, 1150)]
    handler = RecordingHandler(
        [json_response(response(score(ids[0]))), json_response(response(score(ids[149])))]
    )
    connector = _connector(handler, ids)

    first = connector.fetch_page(WINDOW, 0)
    second = connector.fetch_page(WINDOW, first.next_start_index or 0)

    assert str(handler.requests[0].url).startswith("https://api.first.org/data/v1/epss?cve=")
    assert handler.requests[0].url.params["cve"].split(",") == ids[:100]
    assert handler.requests[1].url.params["cve"].split(",") == ids[100:]
    assert (first.next_start_index, first.total_results) == (100, 150)
    assert second.next_start_index is None
    assert [record.cve_id for record in second.records] == [ids[149]]


def test_an_empty_catalog_makes_no_request() -> None:
    handler = RecordingHandler([])

    page = _connector(handler, []).fetch_page(WINDOW, 0)

    assert (page.records, page.next_start_index, handler.requests) == ((), None, [])


# --- Validation --------------------------------------------------------------------------


def test_scores_are_parsed_exactly() -> None:
    handler = RecordingHandler([json_response(response())])

    page = _connector(handler, ["CVE-2099-0001", "CVE-2099-1000"]).fetch_page(WINDOW, 0)

    records = {record.cve_id: record for record in page.records}
    assert records["CVE-2099-0001"].probability == Decimal("0.943210000")
    assert records["CVE-2099-0001"].percentile == Decimal("0.999120000")
    assert records["CVE-2099-1000"].probability == Decimal("0.000430000")
    assert records["CVE-2099-1000"].score_date == date(2099, 3, 1)


@pytest.mark.parametrize(
    ("item", "reason"),
    [
        (score("CVE-2099-0001", value="1.5"), "invalid field epss"),
        (score("CVE-2099-0001", value="NaN"), "invalid field epss"),
        (score("CVE-2099-0001", percentile="-0.1"), "invalid field percentile"),
        ({**score("CVE-2099-0001"), "epss": True}, "invalid field epss"),
        (score("CVE-2099-0001", day="03/01/2099"), "invalid field date"),
        (score("not-a-cve"), "invalid field cve"),
        (score("CVE-2099-7777"), "score for a CVE that was not requested"),
    ],
)
def test_invalid_scores_are_failures(item: dict[str, Any], reason: str) -> None:
    handler = RecordingHandler([json_response(response(item, score("CVE-2099-1000")))])

    page = _connector(handler, ["CVE-2099-0001", "CVE-2099-1000"]).fetch_page(WINDOW, 0)

    assert [record.cve_id for record in page.records] == ["CVE-2099-1000"]
    (failure,) = page.failures
    assert failure.reason.startswith(reason)


def test_duplicate_scores_keep_the_latest_date() -> None:
    handler = RecordingHandler(
        [
            json_response(
                response(
                    score("CVE-2099-0001", value="0.1", day="2099-02-28"),
                    score("CVE-2099-0001", value="0.2", day="2099-03-01"),
                )
            )
        ]
    )

    (record,) = _connector(handler, ["CVE-2099-0001"]).fetch_page(WINDOW, 0).records

    assert record.probability == Decimal("0.200000000")


@pytest.mark.parametrize(
    "payload", [[], {"data": "x"}, {"status": "ERROR", "data": []}, {"data": [1] * 500}]
)
def test_malformed_responses_fail(payload: Any) -> None:
    handler = RecordingHandler([json_response(payload)])

    with pytest.raises(MalformedResponseError):
        _connector(handler, ["CVE-2099-0001"]).fetch_page(WINDOW, 0)


# --- Storage -----------------------------------------------------------------------------


def _record(cve: str, value: str, day: date = date(2099, 3, 1)) -> EpssRecord:
    return EpssRecord(cve, Decimal(value), Decimal("0.5"), day)


def test_bulk_upsert_counts_created_updated_and_unchanged(db: Session) -> None:
    page = SourcePage(records=(_record("CVE-2099-0001", "0.1"), _record("CVE-2099-0002", "0.2")))
    first = store_epss_page(db, page, NOW)
    second = store_epss_page(db, page, NOW + timedelta(days=1))
    changed = SourcePage(
        records=(_record("CVE-2099-0001", "0.3", date(2099, 3, 2)), _record("CVE-2099-0002", "0.2"))
    )
    third = store_epss_page(db, changed, NOW + timedelta(days=2))
    db.commit()

    assert (first.created, first.updated, first.unchanged) == (2, 0, 0)
    assert (second.created, second.updated, second.unchanged) == (0, 0, 2)
    assert (third.created, third.updated, third.unchanged) == (0, 1, 1)
    stored = db.get_one(EpssScore, "CVE-2099-0001")
    assert (stored.probability, stored.score_date) == (Decimal("0.300000000"), date(2099, 3, 2))
    assert stored.first_seen_at == NOW
    assert stored.last_changed_at == NOW + timedelta(days=2)


def test_an_older_score_never_replaces_a_newer_one(db: Session) -> None:
    upsert_epss_scores(db, [_record("CVE-2099-0001", "0.3", date(2099, 3, 2))], NOW)

    created, updated = upsert_epss_scores(
        db, [_record("CVE-2099-0001", "0.9", date(2099, 3, 1))], NOW
    )
    db.commit()

    assert (created, updated) == (0, 0)
    assert db.get_one(EpssScore, "CVE-2099-0001").probability == Decimal("0.300000000")


def test_epss_never_changes_cvss(db: Session) -> None:
    upsert_source_vulnerability(
        db, normalize_item(make_item("CVE-2099-0001", score=9.8, severity="CRITICAL")), NOW
    )
    store_epss_page(db, SourcePage(records=(_record("CVE-2099-0001", "0.001"),)), NOW)
    db.commit()

    from threat_intelligence.vulnerabilities.models import Vulnerability

    vulnerability = db.scalars(select(Vulnerability)).one()
    assert (vulnerability.severity, vulnerability.severity_score) == ("critical", Decimal("9.8"))


# --- Full synchronization ----------------------------------------------------------------


def test_run_scores_the_catalog_across_pages(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    for n in range(120):
        upsert_source_vulnerability(db, normalize_item(make_item(f"CVE-2099-{1000 + n}")), NOW)
    db.commit()
    ids = [f"CVE-2099-{1000 + n}" for n in range(120)]
    handler = RecordingHandler(
        [
            json_response(response(*(score(cve) for cve in ids[:100]))),
            json_response(response(*(score(cve) for cve in ids[100:110]))),
        ]
    )
    connector = epss.create_epss_connector(
        make_settings(),
        session_factory,
        transport=httpx2.MockTransport(handler),
        rate_limiter=MinIntervalRateLimiter(0, clock=FakeMonotonic(), sleep=lambda _: None),
    )

    result = synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=connector,
        options=SyncOptions(
            trigger=RunTrigger.MANUAL, initial_window=epss.INITIAL_WINDOW, budget_seconds=60
        ),
        store=store_epss_page,
        clock=FakeClock(),
    )

    assert (result.status, result.counters.pages, result.counters.created) == ("succeeded", 2, 110)
    # Ten catalog CVEs had no score: they stay unknown (no row), not zero.
    assert db.get(EpssScore, "CVE-2099-1115") is None
    assert db.get_one(IngestionSourceState, "epss").synced_through == NOW
