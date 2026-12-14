"""NVD connector against a mocked CVE API: request parameters, pagination and failures."""

from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from tests.helpers import make_settings
from tests.ingestion_helpers import (
    FakeClock,
    FakeMonotonic,
    RecordingHandler,
    fixture_item,
    json_response,
    make_item,
    nvd_page,
)
from threat_intelligence.ingestion.connector import (
    IncompleteResponseError,
    MalformedResponseError,
    ResponseTooLargeError,
    SourceUnavailableError,
    SyncWindow,
)
from threat_intelligence.ingestion.engine import SyncOptions, synchronize_source
from threat_intelligence.ingestion.http import MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.ingestion.models import IngestionSourceState, RunStatus, RunTrigger
from threat_intelligence.ingestion.sources import nvd
from threat_intelligence.ingestion.sources.nvd import NvdConnector, create_nvd_connector
from threat_intelligence.vulnerabilities.models import Vulnerability

WINDOW = SyncWindow(
    datetime(2099, 1, 1, tzinfo=UTC), datetime(2099, 1, 31, 23, 59, 59, 999000, tzinfo=UTC)
)


def _connector(
    handler: RecordingHandler,
    *,
    api_key: str | None = None,
    results_per_page: int = 100,
    max_attempts: int = 2,
    clock: FakeMonotonic | None = None,
) -> NvdConnector:
    clock = clock or FakeMonotonic()
    return create_nvd_connector(
        make_settings(nvd_api_key=api_key, nvd_results_per_page=results_per_page),
        transport=httpx2.MockTransport(handler),
        rate_limiter=MinIntervalRateLimiter(0, clock=clock, sleep=clock.sleep),
        retry=RetryPolicy(max_attempts=max_attempts, backoff_base=6.0, backoff_max=30.0),
        sleep=clock.sleep,
    )


def test_request_uses_documented_parameters() -> None:
    handler = RecordingHandler([json_response(nvd_page([fixture_item("cve_full")]))])

    page = _connector(handler).fetch_page(WINDOW, 0)

    (request,) = handler.requests
    assert str(request.url).startswith("https://services.nvd.nist.gov/rest/json/cves/2.0?")
    params = request.url.params
    assert params["lastModStartDate"] == "2099-01-01T00:00:00.000+00:00"
    assert params["lastModEndDate"] == "2099-01-31T23:59:59.999+00:00"
    assert params["startIndex"] == "0"
    assert params["resultsPerPage"] == "100"
    # Rejected CVEs must be fetched so that later rejections are recorded.
    assert "noRejected" not in params
    assert "apiKey" not in request.headers
    assert [record.cve_id for record in page.records] == ["CVE-2099-0001"]
    assert page.next_start_index is None


def test_api_key_is_sent_as_header_when_configured() -> None:
    handler = RecordingHandler([json_response(nvd_page([]))])

    _connector(handler, api_key="test-key").fetch_page(WINDOW, 0)

    request = handler.requests[0]
    assert request.headers["apiKey"] == "test-key"
    assert "test-key" not in str(request.url)


def test_request_interval_depends_on_api_key() -> None:
    without_key = create_nvd_connector(make_settings())
    with_key = create_nvd_connector(make_settings(nvd_api_key="test-key"))
    try:
        assert without_key._client.rate_limiter.interval == nvd.REQUEST_INTERVAL_WITHOUT_KEY
        assert with_key._client.rate_limiter.interval == nvd.REQUEST_INTERVAL_WITH_KEY
        assert nvd.REQUEST_INTERVAL_WITHOUT_KEY >= 6.0  # 5 requests per rolling 30 s
    finally:
        without_key.close()
        with_key.close()


def test_pagination_reports_next_index_until_total() -> None:
    items = [fixture_item("cve_full"), fixture_item("cve_minimal")]
    handler = RecordingHandler(
        [
            json_response(nvd_page(items, start_index=0, total=5)),
            json_response(nvd_page([fixture_item("cve_rejected")], start_index=4, total=5)),
        ]
    )
    connector = _connector(handler)

    first = connector.fetch_page(WINDOW, 0)
    last = connector.fetch_page(WINDOW, 4)

    assert (first.next_start_index, first.total_results, first.item_count) == (2, 5, 2)
    assert last.next_start_index is None
    assert handler.requests[1].url.params["startIndex"] == "4"


def test_empty_page_before_the_end_is_retried_until_records_arrive() -> None:
    clock = FakeMonotonic()
    handler = RecordingHandler(
        [
            json_response(nvd_page([], start_index=10, total=50)),
            json_response(nvd_page([fixture_item("cve_full")], start_index=10, total=50)),
        ]
    )

    page = _connector(handler, clock=clock, max_attempts=3).fetch_page(WINDOW, 10)

    assert [record.cve_id for record in page.records] == ["CVE-2099-0001"]
    assert page.next_start_index == 11
    assert [r.url.params["startIndex"] for r in handler.requests] == ["10", "10"]
    # One bounded backoff (6 s with jitter between 50 % and 100 %) before the retry.
    (delay,) = clock.sleeps
    assert 3.0 <= delay <= 6.0


def test_persistent_empty_page_before_the_end_never_closes_the_window() -> None:
    clock = FakeMonotonic()
    handler = RecordingHandler(
        [json_response(nvd_page([], start_index=10, total=50)) for _ in range(3)]
    )

    with pytest.raises(IncompleteResponseError) as error:
        _connector(handler, clock=clock, max_attempts=3).fetch_page(WINDOW, 10)

    assert error.value.retryable is True
    assert error.value.code == "incomplete_response"
    assert "(after 3 attempts)" in str(error.value)
    assert [r.url.params["startIndex"] for r in handler.requests] == ["10", "10", "10"]
    assert len(clock.sleeps) == 2


def test_genuinely_empty_window_is_complete_without_retry() -> None:
    handler = RecordingHandler([json_response(nvd_page([], start_index=0, total=0))])

    page = _connector(handler).fetch_page(WINDOW, 0)

    assert (page.records, page.next_start_index, page.total_results) == ((), None, 0)
    assert len(handler.requests) == 1


@pytest.mark.parametrize(("start_index", "total"), [(50, 50), (60, 50)])
def test_empty_page_at_or_past_the_end_completes_the_window(start_index: int, total: int) -> None:
    # Past the end happens when records leave the window between pages (they were modified
    # again); the next window, which starts at this window's end, picks them up.
    handler = RecordingHandler([json_response(nvd_page([], start_index=start_index, total=total))])

    page = _connector(handler).fetch_page(WINDOW, start_index)

    assert page.next_start_index is None
    assert len(handler.requests) == 1


def test_short_page_before_the_end_continues_at_the_next_index() -> None:
    handler = RecordingHandler(
        [json_response(nvd_page([fixture_item("cve_minimal")], start_index=0, total=3))]
    )

    page = _connector(handler).fetch_page(WINDOW, 0)

    assert page.next_start_index == 1


def test_engine_keeps_its_checkpoint_when_a_window_ends_early(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    """Regression: an inconsistent empty page must not advance the cursor."""
    items = [make_item(f"CVE-2099-{4000 + i}") for i in range(4)]
    handler = RecordingHandler(
        [
            json_response(nvd_page(items[:2], start_index=0, total=4)),
            json_response(nvd_page([], start_index=2, total=4)),
            json_response(nvd_page([], start_index=2, total=4)),
        ]
    )
    options = SyncOptions(
        trigger=RunTrigger.MANUAL, initial_window=timedelta(days=30), budget_seconds=600
    )

    failed = synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=_connector(handler),
        options=options,
        clock=FakeClock(),
    )

    assert (failed.status, failed.error_code, failed.retryable) == (
        RunStatus.FAILED,
        "incomplete_response",
        True,
    )
    state = db.get_one(IngestionSourceState, "nvd")
    assert state.synced_through is None
    assert state.checkpoint is not None
    assert state.checkpoint["start_index"] == 2

    handler.responses.append(json_response(nvd_page(items[2:], start_index=2, total=4)))
    recovered = synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=_connector(handler),
        options=options,
        clock=FakeClock(),
    )

    assert recovered.status == RunStatus.SUCCEEDED
    assert handler.requests[-1].url.params["startIndex"] == "2"
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 4
    assert db.get_one(IngestionSourceState, "nvd").synced_through is not None


def test_malformed_records_are_isolated_from_the_page() -> None:
    bad = fixture_item("cve_minimal")
    bad["cve"]["id"] = "garbage"
    handler = RecordingHandler(
        [json_response(nvd_page([fixture_item("cve_full"), bad, {"unexpected": 1}]))]
    )

    page = _connector(handler).fetch_page(WINDOW, 0)

    assert [record.cve_id for record in page.records] == ["CVE-2099-0001"]
    assert [failure.record_id for failure in page.failures] == [None, None]
    assert page.item_count == 3


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"vulnerabilities": []},
        {"resultsPerPage": 1, "startIndex": 0, "totalResults": -1, "vulnerabilities": []},
        {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": "x"},
        {"resultsPerPage": 1, "startIndex": 7, "totalResults": 9, "vulnerabilities": []},
        nvd_page([{"cve": {}}] * 2001),
    ],
)
def test_malformed_envelope_fails_the_page(payload: object) -> None:
    handler = RecordingHandler([json_response(payload)])

    with pytest.raises(MalformedResponseError):
        _connector(handler).fetch_page(WINDOW, 0)


def test_window_longer_than_nvd_maximum_is_refused() -> None:
    handler = RecordingHandler([])
    window = SyncWindow(WINDOW.start, WINDOW.start + timedelta(days=121))

    with pytest.raises(ValueError, match="maximum"):
        _connector(handler).fetch_page(window, 0)

    assert handler.requests == []


def test_too_large_response_retries_with_smaller_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nvd, "MAX_RESPONSE_BYTES", 5_000)
    small = json_response(nvd_page([fixture_item("cve_minimal")]))
    huge = httpx2.Response(200, content=b" " * 10_000)
    handler = RecordingHandler([huge, huge, small])

    page = _connector(handler, results_per_page=200).fetch_page(WINDOW, 0)

    sizes = [request.url.params["resultsPerPage"] for request in handler.requests]
    assert sizes == ["200", "100", "50"]
    assert [record.cve_id for record in page.records] == ["CVE-2099-0002"]


def test_too_large_response_at_minimum_page_size_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nvd, "MAX_RESPONSE_BYTES", 10)
    handler = RecordingHandler([httpx2.Response(200, content=b" " * 100)])

    with pytest.raises(ResponseTooLargeError):
        _connector(handler, results_per_page=50).fetch_page(WINDOW, 0)


def test_rate_limited_source_is_unavailable_after_bounded_retries() -> None:
    handler = RecordingHandler([json_response({}, 403), json_response({}, 403)])

    with pytest.raises(SourceUnavailableError):
        _connector(handler).fetch_page(WINDOW, 0)

    assert len(handler.requests) == 2
