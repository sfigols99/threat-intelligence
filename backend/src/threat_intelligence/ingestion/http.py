"""Bounded HTTP access to intelligence sources.

Controls applied to every request:

* Only the fixed, configured endpoint can be requested: the URL is validated against an
  allowlist of HTTPS hosts and never derived from source content (no SSRF surface).
* Redirects are not followed; a redirect is reported as a rejected request.
* Connect/read timeouts and a hard cap on the response body size.
* Client-side rate limiting, plus bounded retries with exponential backoff and jitter
  for transient failures (timeouts, connection errors, 403/429 and 5xx).
* Logs and errors carry only status codes and application text. Credentials travel in
  headers and are never logged; response bodies are never logged.
"""

import json
import logging
import random
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

import httpx2

from threat_intelligence.ingestion.connector import (
    MalformedResponseError,
    ResponseTooLargeError,
    SourceRequestRejectedError,
    SourceUnavailableError,
)

logger = logging.getLogger(__name__)

# Status codes that indicate a temporary condition. NVD answers 403 when the rate limit
# is exceeded, so 403 is retried with backoff (a bounded number of times).
RETRYABLE_STATUS_CODES = frozenset({403, 408, 425, 429, 500, 502, 503, 504})
USER_AGENT = "threat-intelligence-ingestion/0.1"


class MinIntervalRateLimiter:
    """Space requests at least ``interval`` seconds apart (thread-safe, per process)."""

    def __init__(
        self,
        interval: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.interval = interval
        self._clock = clock
        self._sleep = sleep
        self._next_allowed: float | None = None
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            if self._next_allowed is not None and now < self._next_allowed:
                self._sleep(self._next_allowed - now)
                now = self._next_allowed
            self._next_allowed = now + self.interval


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 5
    backoff_base: float = 6.0
    backoff_max: float = 120.0

    def delay(self, attempt: int, rng: Callable[[], float]) -> float:
        """Exponential backoff with jitter in [50%, 100%] of the exponential value."""
        exponential = min(self.backoff_max, self.backoff_base * 2.0 ** (attempt - 1))
        return exponential * (0.5 + rng() / 2)


def validate_endpoint(url: str, allowed_hosts: frozenset[str]) -> str:
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.hostname is None
        or parts.hostname not in allowed_hosts
        or parts.username is not None
        or parts.password is not None
        or parts.port not in {None, 443}
        or parts.query
        or parts.fragment
    ):
        raise ValueError("source endpoint must be an HTTPS URL on an allowed host")
    return url


class JsonSourceClient:
    """GET a document from one fixed endpoint with the controls described above.

    ``get_json`` decodes JSON; ``get_bytes`` returns the bounded raw body (e.g. XML feeds).
    """

    def __init__(
        self,
        *,
        endpoint: str,
        allowed_hosts: frozenset[str],
        timeout_seconds: float,
        max_response_bytes: int,
        rate_limiter: MinIntervalRateLimiter,
        retry: RetryPolicy,
        headers: Mapping[str, str] | None = None,
        accept: str = "application/json",
        transport: httpx2.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        rng: Callable[[], float] = random.random,
    ) -> None:
        self.endpoint = validate_endpoint(endpoint, allowed_hosts)
        self.max_response_bytes = max_response_bytes
        self.rate_limiter = rate_limiter
        self.retry = retry
        self._sleep = sleep
        self._rng = rng
        self._client = httpx2.Client(
            headers={"User-Agent": USER_AGENT, "Accept": accept, **(headers or {})},
            timeout=httpx2.Timeout(timeout_seconds, connect=min(10.0, timeout_seconds)),
            follow_redirects=False,
            transport=transport,
            limits=httpx2.Limits(max_connections=2, max_keepalive_connections=1),
        )

    def close(self) -> None:
        self._client.close()

    def backoff(self, attempt: int) -> float:
        """Sleep before retrying after ``attempt`` failed attempts; returns the delay."""
        delay = self.retry.delay(attempt, self._rng)
        self._sleep(delay)
        return delay

    def get_json(self, params: Mapping[str, str | int]) -> Any:
        """Return the decoded JSON body, retrying transient failures a bounded number of times."""
        body = self.get_bytes(params)
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            raise MalformedResponseError("response is not valid JSON") from None

    def get_bytes(self, params: Mapping[str, str | int]) -> bytes:
        """Return the raw, size-bounded body; transient failures are retried (bounded)."""
        for attempt in range(1, self.retry.max_attempts + 1):
            self.rate_limiter.wait()
            try:
                return self._attempt(params)
            except _RetryableError as error:
                if attempt == self.retry.max_attempts:
                    raise SourceUnavailableError(
                        f"{error.reason} (after {attempt} attempts)"
                    ) from None
                delay = self.retry.delay(attempt, self._rng)
                if error.retry_after is not None:
                    delay = max(delay, min(error.retry_after, self.retry.backoff_max))
                logger.warning(
                    "source request failed; retrying",
                    extra={
                        "reason": error.reason,
                        "attempt": attempt,
                        "max_attempts": self.retry.max_attempts,
                        "retry_in_seconds": round(delay, 2),
                    },
                )
                self._sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    def _attempt(self, params: Mapping[str, str | int]) -> bytes:
        try:
            with self._client.stream("GET", self.endpoint, params=dict(params)) as response:
                status = response.status_code
                if status in RETRYABLE_STATUS_CODES:
                    raise _RetryableError(f"HTTP {status}", _retry_after(response))
                if 300 <= status < 400:
                    raise SourceRequestRejectedError(f"unexpected redirect (HTTP {status})")
                if status != 200:
                    raise SourceRequestRejectedError(f"request rejected (HTTP {status})")
                return self._read_bounded(response)
        except httpx2.TimeoutException:
            raise _RetryableError("request timed out", None) from None
        except httpx2.TransportError:
            raise _RetryableError("connection error", None) from None

    def _read_bounded(self, response: httpx2.Response) -> bytes:
        declared = response.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_response_bytes:
            raise ResponseTooLargeError("response exceeds the size limit")
        chunks: list[bytes] = []
        received = 0
        for chunk in response.iter_bytes():
            received += len(chunk)
            if received > self.max_response_bytes:
                raise ResponseTooLargeError("response exceeds the size limit")
            chunks.append(chunk)
        return b"".join(chunks)


class _RetryableError(Exception):
    def __init__(self, reason: str, retry_after: float | None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


def _retry_after(response: httpx2.Response) -> float | None:
    value = response.headers.get("retry-after")
    if value is None:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - time.time())
