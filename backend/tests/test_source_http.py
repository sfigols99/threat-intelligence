"""Bounded source HTTP client: retries, backoff, rate limiting, size limits and redirects."""

import logging

import httpx2
import pytest

from tests.ingestion_helpers import FakeMonotonic, RecordingHandler, json_response
from threat_intelligence.ingestion.connector import (
    MalformedResponseError,
    ResponseTooLargeError,
    SourceRequestRejectedError,
    SourceUnavailableError,
)
from threat_intelligence.ingestion.http import (
    JsonSourceClient,
    MinIntervalRateLimiter,
    RetryPolicy,
    validate_endpoint,
)

ENDPOINT = "https://source.example.test/api"
HOSTS = frozenset({"source.example.test"})


def _client(
    handler: RecordingHandler,
    clock: FakeMonotonic,
    *,
    max_attempts: int = 4,
    max_bytes: int = 1024,
    headers: dict[str, str] | None = None,
) -> JsonSourceClient:
    return JsonSourceClient(
        endpoint=ENDPOINT,
        allowed_hosts=HOSTS,
        timeout_seconds=5,
        max_response_bytes=max_bytes,
        rate_limiter=MinIntervalRateLimiter(6.0, clock=clock, sleep=clock.sleep),
        retry=RetryPolicy(max_attempts=max_attempts, backoff_base=2.0, backoff_max=30.0),
        headers=headers,
        transport=httpx2.MockTransport(handler),
        sleep=clock.sleep,
        rng=lambda: 1.0,
    )


def test_returns_json_and_sends_parameters() -> None:
    handler = RecordingHandler([json_response({"ok": True})])

    result = _client(handler, FakeMonotonic()).get_json({"startIndex": 0, "q": "a b"})

    assert result == {"ok": True}
    (request,) = handler.requests
    assert request.url.host == "source.example.test"
    assert request.url.params["startIndex"] == "0"
    assert request.url.params["q"] == "a b"
    assert request.headers["accept"] == "application/json"


@pytest.mark.parametrize("status", [403, 429, 500, 502, 503, 504])
def test_transient_status_is_retried_with_exponential_backoff(status: int) -> None:
    clock = FakeMonotonic()
    handler = RecordingHandler(
        [json_response({}, status), json_response({}, status), json_response({"ok": 1})]
    )

    assert _client(handler, clock).get_json({}) == {"ok": 1}

    assert len(handler.requests) == 3
    # Backoff of 2 s, then the rate limiter tops up to its 6 s spacing (4 s); backoff of
    # 4 s, then the limiter waits the remaining 2 s. Jitter is fixed at 100 %.
    assert clock.sleeps == [2.0, 4.0, 4.0, 2.0]


def test_retries_are_bounded() -> None:
    clock = FakeMonotonic()
    handler = RecordingHandler([json_response({}, 503) for _ in range(3)])

    with pytest.raises(SourceUnavailableError, match=r"HTTP 503 \(after 3 attempts\)"):
        _client(handler, clock, max_attempts=3).get_json({})

    assert len(handler.requests) == 3


def test_timeouts_and_connection_errors_are_retried() -> None:
    handler = RecordingHandler(
        [
            httpx2.ReadTimeout("slow"),
            httpx2.ConnectError("refused"),
            json_response({"ok": True}),
        ]
    )

    assert _client(handler, FakeMonotonic()).get_json({}) == {"ok": True}


def test_exhausted_timeouts_raise_unavailable_without_details() -> None:
    handler = RecordingHandler([httpx2.ReadTimeout("secret-host:1234") for _ in range(2)])

    with pytest.raises(SourceUnavailableError) as error:
        _client(handler, FakeMonotonic(), max_attempts=2).get_json({})

    assert str(error.value) == "request timed out (after 2 attempts)"
    assert error.value.retryable is True


def test_retry_after_header_is_honoured_within_bounds() -> None:
    clock = FakeMonotonic()
    handler = RecordingHandler(
        [
            json_response({}, 429, **{"Retry-After": "20"}),
            json_response({}, 429, **{"Retry-After": "86400"}),
            json_response({"ok": 1}),
        ]
    )

    _client(handler, clock).get_json({})

    assert 20.0 in clock.sleeps
    # A huge Retry-After is capped at the policy's maximum backoff.
    assert 30.0 in clock.sleeps
    assert max(clock.sleeps) == 30.0


@pytest.mark.parametrize("status", [400, 401, 404, 410])
def test_client_errors_are_not_retried(status: int) -> None:
    handler = RecordingHandler([json_response({"message": "secret detail"}, status)])

    with pytest.raises(SourceRequestRejectedError) as error:
        _client(handler, FakeMonotonic()).get_json({})

    assert len(handler.requests) == 1
    assert str(error.value) == f"request rejected (HTTP {status})"
    assert error.value.retryable is False


def test_redirects_are_not_followed() -> None:
    handler = RecordingHandler(
        [httpx2.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})]
    )

    with pytest.raises(SourceRequestRejectedError, match="unexpected redirect"):
        _client(handler, FakeMonotonic()).get_json({})

    assert len(handler.requests) == 1


def test_oversized_declared_response_is_rejected() -> None:
    handler = RecordingHandler(
        [httpx2.Response(200, content=b"{}", headers={"Content-Length": "999999"})]
    )

    with pytest.raises(ResponseTooLargeError):
        _client(handler, FakeMonotonic(), max_bytes=100).get_json({})


def test_oversized_streamed_response_is_rejected() -> None:
    def stream() -> httpx2.ByteStream:
        return httpx2.ByteStream(b"[" + b"1," * 200 + b"1]")

    handler = RecordingHandler([httpx2.Response(200, stream=stream())])

    with pytest.raises(ResponseTooLargeError):
        _client(handler, FakeMonotonic(), max_bytes=100).get_json({})


@pytest.mark.parametrize("body", [b"not json", b"{", b"[" * 100_000 + b"]" * 100_000])
def test_malformed_json_is_reported(body: bytes) -> None:
    handler = RecordingHandler([httpx2.Response(200, content=body)])

    with pytest.raises(MalformedResponseError):
        _client(handler, FakeMonotonic(), max_bytes=1_000_000).get_json({})


def test_rate_limiter_spaces_requests() -> None:
    clock = FakeMonotonic()
    handler = RecordingHandler([json_response({}) for _ in range(3)])
    client = _client(handler, clock)

    for _ in range(3):
        client.get_json({})

    assert clock.sleeps == [6.0, 6.0]


def test_rate_limiter_does_not_wait_after_idle_period() -> None:
    clock = FakeMonotonic()
    limiter = MinIntervalRateLimiter(6.0, clock=clock, sleep=clock.sleep)

    limiter.wait()
    clock.value += 10
    limiter.wait()

    assert clock.sleeps == []


def test_credentials_are_sent_in_headers_and_never_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    handler = RecordingHandler([json_response({}, 503), json_response({})])

    with caplog.at_level(logging.DEBUG):
        _client(handler, FakeMonotonic(), headers={"apiKey": "super-secret-key"}).get_json(
            {"startIndex": 0}
        )

    assert all(r.headers["apiKey"] == "super-secret-key" for r in handler.requests)
    assert "super-secret-key" not in str(handler.requests[0].url)
    assert "super-secret-key" not in caplog.text
    assert "source request failed; retrying" in caplog.text


@pytest.mark.parametrize(
    "url",
    [
        "http://source.example.test/api",
        "https://other.example.test/api",
        "https://user:pass@source.example.test/api",
        "https://source.example.test:8443/api",
        "https://source.example.test/api?x=1",
        "https://169.254.169.254/latest",
        "file:///etc/passwd",
    ],
)
def test_endpoint_must_be_https_on_an_allowed_host(url: str) -> None:
    with pytest.raises(ValueError, match="allowed host"):
        validate_endpoint(url, HOSTS)


def test_endpoint_validation_accepts_the_configured_endpoint() -> None:
    assert validate_endpoint(ENDPOINT, HOSTS) == ENDPOINT
