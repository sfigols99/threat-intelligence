"""CISA KEV: normalization, snapshot semantics, storage, catalog projection and a full run."""

import copy
import json
from datetime import date, datetime, timedelta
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
    fixture_item,
    json_response,
)
from threat_intelligence.exploitation.models import KevEntry
from threat_intelligence.exploitation.store import KEV_SOURCE, mark_kev_removals
from threat_intelligence.ingestion.connector import (
    MalformedResponseError,
    SourcePage,
    SyncWindow,
)
from threat_intelligence.ingestion.engine import SyncOptions, synchronize_source
from threat_intelligence.ingestion.http import MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.ingestion.models import IngestionRun, IngestionSourceState, RunTrigger
from threat_intelligence.ingestion.sources import kev
from threat_intelligence.ingestion.sources.nvd import normalize_item
from threat_intelligence.ingestion.storage import store_kev_page
from threat_intelligence.vulnerabilities.models import Vulnerability, VulnerabilitySourceRecord
from threat_intelligence.vulnerabilities.queries import get_vulnerability_detail
from threat_intelligence.vulnerabilities.store import upsert_source_vulnerability

FIXTURE = Path(__file__).parent / "fixtures" / "kev" / "catalog.json"
WINDOW = SyncWindow(NOW - timedelta(days=1), NOW)


def catalog() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return copy.deepcopy(data)


def _connector(handler: RecordingHandler, endpoint: str = "github") -> kev.KevConnector:
    clock = FakeMonotonic()
    return kev.create_kev_connector(
        make_settings(kev_endpoint=endpoint),
        transport=httpx2.MockTransport(handler),
        retry=RetryPolicy(max_attempts=2, backoff_base=1.0),
        rate_limiter=MinIntervalRateLimiter(0, clock=clock, sleep=clock.sleep),
        sleep=clock.sleep,
    )


def _page(data: dict[str, Any]) -> SourcePage[Any]:
    return _connector(RecordingHandler([json_response(data)])).fetch_page(WINDOW, 0)


# --- Connector ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("endpoint", "url"),
    [
        (
            "github",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
        ),
        (
            "cisa",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        ),
    ],
)
def test_reads_the_fixed_catalog_url(endpoint: str, url: str) -> None:
    handler = RecordingHandler([json_response(catalog())])

    _connector(handler, endpoint).fetch_page(WINDOW, 0)

    (request,) = handler.requests
    assert str(request.url) == url


def test_normalizes_entries_without_inventing_values() -> None:
    page = _page(catalog())

    assert page.complete_snapshot is True
    assert page.next_start_index is None
    assert page.failures == ()
    records = {record.cve_id: record for record in page.records}
    first = records["CVE-2099-0001"]
    assert first.vulnerability_name == "Example Vendor Widget Server SQL Injection Vulnerability"
    assert first.date_added == date(2099, 2, 27)
    assert first.due_date == date(2099, 3, 20)
    assert first.known_ransomware_use is True
    assert first.cwes == ("CWE-89",)
    assert first.catalog_version == "2099.03.01"
    assert first.reference_urls == (
        "https://advisories.example-vendor.test/2099/0001",
        "https://nvd.nist.gov/vuln/detail/CVE-2099-0001",
    )
    second = records["CVE-2099-0500"]
    # "Unknown" ransomware use stays unknown; it is never turned into "no".
    assert second.known_ransomware_use is None
    # Trailing punctuation is trimmed and non-http(s) schemes are never extracted.
    assert second.reference_urls == ("https://acme.test/security/2099-0500",)
    assert records["CVE-2098-1234"].notes is None
    assert records["CVE-2098-1234"].reference_urls == ()


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"cveID": "CVE-99-1"}, "invalid field cveID"),
        ({"dateAdded": "03/01/2099"}, "invalid field dateAdded"),
        ({"dateAdded": 20990301}, "invalid field dateAdded"),
        ({"vulnerabilityName": ""}, "invalid field vulnerabilityName"),
        ({"shortDescription": "\x00\x01"}, "shortDescription is empty"),
        ({"vendorProject": "x" * 256}, "invalid field vendorProject"),
    ],
)
def test_invalid_entries_are_failures_not_run_errors(change: dict[str, Any], reason: str) -> None:
    data = catalog()
    data["vulnerabilities"][1].update(change)

    page = _page(data)

    assert len(page.records) == 2
    (failure,) = page.failures
    assert failure.reason.startswith(reason)
    # Only well-formed identifiers are echoed; content never is.
    assert failure.record_id in {None, "CVE-2099-0500"}


def test_duplicate_entries_are_reported() -> None:
    data = catalog()
    data["vulnerabilities"].append(copy.deepcopy(data["vulnerabilities"][0]))
    data["count"] = 4

    page = _page(data)

    assert [failure.reason for failure in page.failures] == ["duplicate entry in catalog"]


def test_a_count_mismatch_is_not_a_complete_snapshot() -> None:
    data = catalog()
    data["count"] = 1000

    assert _page(data).complete_snapshot is False


@pytest.mark.parametrize(
    "payload",
    [[], {"vulnerabilities": []}, {"count": "x", "vulnerabilities": []}, "not json object"],
)
def test_malformed_catalog_fails_the_run(payload: Any) -> None:
    with pytest.raises(MalformedResponseError):
        _page(payload)


# --- Storage -----------------------------------------------------------------------------


def _store(db: Session, data: dict[str, Any], at: datetime = NOW) -> Any:
    result = store_kev_page(db, _page(data), at)
    db.commit()
    return result


def test_entries_are_stored_and_projected_into_the_catalog(db: Session) -> None:
    result = _store(db, catalog())

    assert (result.created, result.updated, result.unchanged) == (3, 0, 0)
    entry = db.get_one(KevEntry, "CVE-2099-0001")
    assert entry.required_action.startswith("Apply mitigations")
    assert entry.removed_at is None
    # KEV-only CVEs are browsable: title and description come from KEV, nothing else is
    # invented (no publication date, no severity).
    detail = get_vulnerability_detail(db, "CVE-2099-0500")
    assert detail is not None
    vulnerability = detail.vulnerability
    assert vulnerability.title == "Acme Router OS Authentication Bypass Vulnerability"
    assert vulnerability.description is not None
    assert vulnerability.published_at is None
    assert vulnerability.severity is None
    assert [w.cwe_id for w in detail.weaknesses] == ["CWE-287", "CWE-288"]
    assert [r.url for r in detail.references] == ["https://acme.test/security/2099-0500"]


def test_nvd_remains_the_preferred_source(db: Session) -> None:
    upsert_source_vulnerability(db, normalize_item(fixture_item("cve_full")), NOW)
    db.commit()
    nvd_description = db.scalars(select(Vulnerability.description)).one()

    _store(db, catalog())

    vulnerability = db.scalars(
        select(Vulnerability).where(Vulnerability.cve_id == "CVE-2099-0001")
    ).one()
    # NVD's description and severity stay; KEV fills the title NVD does not have.
    assert vulnerability.description == nvd_description
    assert vulnerability.severity_source == "nvd"
    assert vulnerability.title == "Example Vendor Widget Server SQL Injection Vulnerability"
    assert vulnerability.published_at is not None


def test_reimport_is_idempotent_and_changes_are_updates(db: Session) -> None:
    _store(db, catalog())
    assert _store(db, catalog(), NOW + timedelta(hours=6)).unchanged == 3

    data = catalog()
    data["vulnerabilities"][0]["dueDate"] = "2099-04-01"
    result = _store(db, data, NOW + timedelta(hours=12))

    assert (result.created, result.updated, result.unchanged) == (0, 1, 2)
    entry = db.get_one(KevEntry, "CVE-2099-0001")
    db.refresh(entry)
    assert entry.due_date == date(2099, 4, 1)
    assert entry.first_seen_at == NOW
    assert entry.last_changed_at == NOW + timedelta(hours=12)


def test_entries_missing_from_a_complete_snapshot_are_marked_removed(db: Session) -> None:
    data = catalog()
    for index in range(20):
        entry = copy.deepcopy(data["vulnerabilities"][2])
        entry["cveID"] = f"CVE-2097-{1000 + index}"
        data["vulnerabilities"].append(entry)
    data["count"] = len(data["vulnerabilities"])
    _store(db, data)

    data["vulnerabilities"] = [v for v in data["vulnerabilities"] if v["cveID"] != "CVE-2099-0500"]
    data["count"] -= 1
    result = _store(db, data, NOW + timedelta(days=1))

    assert result.updated == 1
    removed = db.get_one(KevEntry, "CVE-2099-0500")
    db.refresh(removed)
    assert removed.removed_at == NOW + timedelta(days=1)
    # The projection is gone (and so is the KEV-only catalog row); the entry is kept.
    assert get_vulnerability_detail(db, "CVE-2099-0500") is None

    # Listed again later: the entry is restored.
    data["vulnerabilities"].append(catalog()["vulnerabilities"][1])
    data["count"] += 1
    _store(db, data, NOW + timedelta(days=2))
    db.refresh(removed)
    assert removed.removed_at is None
    assert get_vulnerability_detail(db, "CVE-2099-0500") is not None


def test_incomplete_or_suspicious_snapshots_never_remove_entries(db: Session) -> None:
    _store(db, catalog())

    truncated = catalog()
    truncated["vulnerabilities"] = truncated["vulnerabilities"][:1]
    _store(db, truncated, NOW + timedelta(days=1))  # count (3) != entries (1): incomplete

    assert db.scalars(select(KevEntry).where(KevEntry.removed_at.is_not(None))).all() == []
    # Complete, but listing far fewer entries than stored: the guard refuses removals.
    assert mark_kev_removals(db, {"CVE-2099-0001"}, NOW) == 0


def test_invalid_entries_are_never_treated_as_removed(db: Session) -> None:
    _store(db, catalog())
    data = catalog()
    data["vulnerabilities"][1]["dateAdded"] = "not a date"

    _store(db, data, NOW + timedelta(days=1))

    assert db.get_one(KevEntry, "CVE-2099-0500").removed_at is None


# --- Full synchronization ----------------------------------------------------------------


def test_synchronization_run_records_statistics_and_freshness(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    handler = RecordingHandler([json_response(catalog()), json_response(catalog())])
    clock = FakeClock()
    options = SyncOptions(
        trigger=RunTrigger.MANUAL, initial_window=kev.INITIAL_WINDOW, budget_seconds=60
    )

    first = synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=_connector(handler),
        options=options,
        store=store_kev_page,
        clock=clock,
    )
    clock.advance(timedelta(hours=6))
    second = synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=_connector(handler),
        options=options,
        store=store_kev_page,
        clock=clock,
    )

    assert (first.status, first.counters.created, first.counters.pages) == ("succeeded", 3, 1)
    assert (second.status, second.counters.unchanged) == ("succeeded", 3)
    state = db.get_one(IngestionSourceState, KEV_SOURCE)
    assert state.synced_through == NOW + timedelta(hours=6)
    assert state.checkpoint is None
    runs = db.scalars(select(IngestionRun).order_by(IngestionRun.started_at)).all()
    assert [run.records_processed for run in runs] == [3, 3]
    assert (
        db.scalar(
            select(VulnerabilitySourceRecord.source).where(
                VulnerabilitySourceRecord.source_record_id == "CVE-2099-0001"
            )
        )
        == KEV_SOURCE
    )


def test_a_failed_download_keeps_previous_data(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    _store(db, catalog())
    handler = RecordingHandler([httpx2.Response(503), httpx2.Response(503)])

    result = synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=_connector(handler),
        options=SyncOptions(
            trigger=RunTrigger.SCHEDULED, initial_window=kev.INITIAL_WINDOW, budget_seconds=60
        ),
        store=store_kev_page,
        clock=FakeClock(NOW + timedelta(days=1)),
    )

    assert (result.status, result.error_code, result.retryable) == (
        "failed",
        "source_unavailable",
        True,
    )
    assert len(db.scalars(select(KevEntry)).all()) == 3
