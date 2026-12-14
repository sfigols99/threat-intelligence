"""NVD connector against a mocked CVE API: request parameters, pagination and failures."""

from datetime import UTC, datetime, timedelta

import httpx2
import pytest

from tests.helpers import make_settings
from tests.ingestion_helpers import (
    FakeMonotonic,
    RecordingHandler,
    fixture_item,
    json_response,
    nvd_page,
)
from threat_intelligence.ingestion.connector import (
    MalformedResponseError,
    ResponseTooLargeError,
    SourceUnavailableError,
    SyncWindow,
)
from threat_intelligence.ingestion.http import MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.ingestion.sources import nvd
from threat_intelligence.ingestion.sources.nvd import NvdConnector, create_nvd_connector

WINDOW = SyncWindow(
    datetime(2099, 1, 1, tzinfo=UTC), datetime(2099, 1, 31, 23, 59, 59, 999000, tzinfo=UTC)
)


def _connector(
    handler: RecordingHandler, *, api_key: str | None = None, results_per_page: int = 100
) -> NvdConnector:
    clock = FakeMonotonic()
    return create_nvd_connector(
        make_settings(nvd_api_key=api_key, nvd_results_per_page=results_per_page),
        transport=httpx2.MockTransport(handler),
        rate_limiter=MinIntervalRateLimiter(0, clock=clock, sleep=clock.sleep),
        retry=RetryPolicy(max_attempts=2, backoff_base=0, backoff_max=0),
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


def test_empty_page_ends_the_window_even_if_total_is_larger() -> None:
    handler = RecordingHandler([json_response(nvd_page([], start_index=10, total=50))])

    page = _connector(handler).fetch_page(WINDOW, 10)

    assert page.records == ()
    assert page.next_start_index is None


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
