"""Deterministic NVD fixtures, a scriptable fake connector and HTTP mocks for ingestion tests."""

import copy
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any

import httpx2

from threat_intelligence.ingestion.connector import (
    RecordFailure,
    SourceError,
    SourcePage,
    SyncWindow,
)
from threat_intelligence.ingestion.sources.nvd import RecordValidationError, normalize_item
from threat_intelligence.vulnerabilities.domain import SourceVulnerability

FIXTURES = Path(__file__).parent / "fixtures" / "nvd"
NOW = datetime(2099, 3, 1, 12, 0, tzinfo=UTC)


@cache
def _load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    return data


def fixture_item(name: str) -> dict[str, Any]:
    """A deep copy of a fixture file (one element of the API's ``vulnerabilities`` array)."""
    return copy.deepcopy(_load(name))


def nvd_timestamp(value: datetime) -> str:
    """NVD's response timestamp format: UTC, milliseconds, no offset."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}"


def make_item(
    cve_id: str,
    *,
    last_modified: datetime = NOW - timedelta(days=1),
    published: datetime | None = None,
    description: str = "Synthetic test vulnerability.",
    score: float | None = None,
    severity: str | None = None,
    status: str = "Analyzed",
) -> dict[str, Any]:
    metrics: dict[str, Any] = {}
    if score is not None:
        metrics["cvssMetricV31"] = [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": score,
                    "baseSeverity": severity,
                },
            }
        ]
    return {
        "cve": {
            "id": cve_id,
            "sourceIdentifier": "cve@example.org",
            "published": nvd_timestamp(published or last_modified),
            "lastModified": nvd_timestamp(last_modified),
            "vulnStatus": status,
            "descriptions": [{"lang": "en", "value": description}],
            "metrics": metrics,
            "references": [{"url": f"https://example.org/{cve_id}", "source": "cve@example.org"}],
        }
    }


def nvd_page(
    items: list[dict[str, Any]], *, start_index: int = 0, total: int | None = None
) -> dict[str, Any]:
    return {
        "resultsPerPage": len(items),
        "startIndex": start_index,
        "totalResults": len(items) if total is None else total,
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2099-03-01T12:00:00.000",
        "vulnerabilities": items,
    }


def normalized(item: dict[str, Any]) -> SourceVulnerability:
    return normalize_item(item)


@dataclass
class FakeConnector:
    """In-memory connector. ``records`` are served page by page for any window that
    contains their modification time, mimicking NVD's last-modified filtering."""

    records: list[dict[str, Any]] = field(default_factory=list)
    page_size: int = 2
    name: str = "nvd"
    display_name: str = "Fake NVD"
    attribution: str = "Fake attribution"
    terms_url: str = "https://example.org/terms"
    max_window: timedelta = timedelta(days=120)
    window_overlap: timedelta = timedelta(hours=1)
    # Called before each fetch with (call number, window, start index); may raise.
    before_fetch: Callable[[int, SyncWindow, int], None] | None = None
    calls: list[tuple[SyncWindow, int]] = field(default_factory=list)
    closed: bool = False

    def fetch_page(self, window: SyncWindow, start_index: int) -> SourcePage[SourceVulnerability]:
        self.calls.append((window, start_index))
        if self.before_fetch is not None:
            self.before_fetch(len(self.calls), window, start_index)
        # Like NVD, both window bounds are inclusive.
        matching = [item for item in self.records if window.start <= _modified(item) <= window.end]
        chunk = matching[start_index : start_index + self.page_size]
        records = []
        failures = []
        for item in chunk:
            try:
                records.append(normalize_item(item))
            except RecordValidationError as error:
                failures.append(RecordFailure(error.record_id, error.reason))
        next_index = start_index + len(chunk)
        return SourcePage(
            records=tuple(records),
            failures=tuple(failures),
            next_start_index=None if next_index >= len(matching) or not chunk else next_index,
            total_results=len(matching),
            item_count=len(chunk),
        )

    def close(self) -> None:
        self.closed = True


def _modified(item: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(item["cve"]["lastModified"]).replace(tzinfo=UTC)


def fail_on_call(call_number: int, error: Exception) -> Callable[[int, SyncWindow, int], None]:
    def hook(number: int, _window: SyncWindow, _start: int) -> None:
        if number == call_number:
            raise error

    return hook


class TransientError(SourceError):
    code = "source_unavailable"
    retryable = True


@dataclass
class RecordingHandler:
    """httpx2 MockTransport handler that replays scripted responses and records requests."""

    responses: list[httpx2.Response | Exception]
    requests: list[httpx2.Request] = field(default_factory=list)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("unexpected extra request")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def json_response(payload: Any, status_code: int = 200, **headers: str) -> httpx2.Response:
    return httpx2.Response(status_code, json=payload, headers=headers)


class FakeClock:
    def __init__(self, start: datetime = NOW) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, delta: timedelta) -> None:
        self.now += delta


class FakeMonotonic:
    def __init__(self) -> None:
        self.value = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.value += seconds
