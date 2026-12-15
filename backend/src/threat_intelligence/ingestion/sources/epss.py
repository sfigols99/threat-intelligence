"""FIRST Exploit Prediction Scoring System (EPSS) connector.

EPSS publishes a daily probability that a CVE will be exploited in the next 30 days, and
its percentile among all scored CVEs. It is a prediction, not evidence of exploitation,
and it is never combined with CVSS.

This connector scores the CVEs that are in the local catalog: each run takes the
catalog's CVE identifiers (in identifier order) and requests them from the FIRST EPSS
API in batches (``cve=CVE-1,CVE-2,...``). It is a snapshot source: the window is ignored
and the checkpoint is the position in that identifier list. CVEs added to the catalog
while a run is in progress are scored by the next run.

The endpoint is fixed in code. FIRST's documentation (https://www.first.org/epss/) could
not be reached from the implementation environment; the request format, rate limits and
usage terms must be re-verified by the owner before enabling this source (see
docs/INGESTION.md). The source is disabled by default.
"""

import time
from collections.abc import Callable
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from threat_intelligence.config import Settings
from threat_intelligence.exploitation.domain import EpssRecord
from threat_intelligence.ingestion.connector import (
    MalformedResponseError,
    RecordFailure,
    SourcePage,
    SyncWindow,
)
from threat_intelligence.ingestion.http import JsonSourceClient, MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.vulnerabilities.domain import CVE_ID_PATTERN
from threat_intelligence.vulnerabilities.models import Vulnerability

SOURCE_NAME = "epss"
DISPLAY_NAME = "FIRST Exploit Prediction Scoring System (EPSS)"
ENDPOINT = "https://api.first.org/data/v1/epss"
ALLOWED_HOSTS = frozenset({"api.first.org"})
TERMS_URL = "https://www.first.org/epss/"
ATTRIBUTION = "Exploit Prediction Scoring System (EPSS) scores provided by FIRST (first.org/epss)."

MAX_WINDOW = timedelta(days=36_500)
WINDOW_OVERLAP = timedelta(0)
INITIAL_WINDOW = timedelta(days=1)
# Conservative spacing: FIRST's published API limits could not be verified.
REQUEST_INTERVAL_SECONDS = 2.0
REQUEST_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
BATCH_SIZE = 100
# Keeps the request URL well below common 2 KiB limits.
MAX_QUERY_CHARS = 1800
_SCALE = Decimal("0.000000001")


class _EpssModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class _Response(_EpssModel):
    status: str | None = Field(default=None, max_length=32)
    data: list[Any] = Field(default_factory=list, max_length=BATCH_SIZE * 2)


class _Score(_EpssModel):
    cve: str = Field(max_length=32)
    epss: Decimal
    percentile: Decimal
    date: date

    @field_validator("cve")
    @classmethod
    def _cve_id(cls, value: str) -> str:
        if not CVE_ID_PATTERN.fullmatch(value):
            raise ValueError("not a CVE identifier")
        return value

    @field_validator("epss", "percentile", mode="before")
    @classmethod
    def _probability(cls, value: object) -> object:
        # The API returns probabilities as decimal strings; floats are accepted as text.
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ValueError("not a number")
        try:
            number = Decimal(str(value).strip())
        except InvalidOperation:
            raise ValueError("not a number") from None
        if not number.is_finite() or not Decimal(0) <= number <= Decimal(1):
            raise ValueError("not a probability")
        return number.quantize(_SCALE)

    @field_validator("date", mode="before")
    @classmethod
    def _iso_date(cls, value: object) -> object:
        if not isinstance(value, str) or len(value) != 10:
            raise ValueError("date must be YYYY-MM-DD")
        return value


def catalog_cve_ids(session_factory: sessionmaker[Session]) -> Callable[[], list[str]]:
    """CVE identifiers of the catalog's non-rejected vulnerabilities, in identifier order."""

    def load() -> list[str]:
        with session_factory() as db:
            return list(
                db.scalars(
                    select(Vulnerability.cve_id)
                    .where(Vulnerability.cve_id.is_not(None), Vulnerability.is_rejected.is_(False))
                    .order_by(Vulnerability.cve_id)
                )
            )

    return load


def next_batch(cve_ids: list[str], start_index: int) -> list[str]:
    """The identifiers for one request, bounded by count and by query length."""
    batch: list[str] = []
    length = 0
    for cve_id in cve_ids[start_index : start_index + BATCH_SIZE]:
        added = len(cve_id) + (1 if batch else 0)
        if batch and length + added > MAX_QUERY_CHARS:
            break
        batch.append(cve_id)
        length += added
    return batch


class EpssConnector:
    name = SOURCE_NAME
    display_name = DISPLAY_NAME
    attribution = ATTRIBUTION
    terms_url = TERMS_URL
    max_window = MAX_WINDOW
    window_overlap = WINDOW_OVERLAP

    def __init__(self, client: JsonSourceClient, cve_ids: Callable[[], list[str]]) -> None:
        self._client = client
        self._load_cve_ids = cve_ids
        self._cve_ids: list[str] | None = None

    def close(self) -> None:
        self._client.close()

    def fetch_page(self, window: SyncWindow, start_index: int) -> SourcePage[EpssRecord]:
        if self._cve_ids is None:
            # Read once per run, so pages within a run see a stable list.
            self._cve_ids = self._load_cve_ids()
        total = len(self._cve_ids)
        batch = next_batch(self._cve_ids, start_index)
        if not batch:
            return SourcePage(records=(), next_start_index=None, total_results=total)
        payload = self._client.get_json({"cve": ",".join(batch)})
        try:
            response = _Response.model_validate(payload)
        except ValidationError:
            raise MalformedResponseError("response does not match the EPSS API format") from None
        if response.status is not None and response.status.upper() != "OK":
            raise MalformedResponseError("the EPSS API did not report success")

        requested = set(batch)
        latest: dict[str, EpssRecord] = {}
        failures: list[RecordFailure] = []
        for item in response.data:
            raw_id = item.get("cve") if isinstance(item, dict) else None
            record_id = (
                raw_id if isinstance(raw_id, str) and CVE_ID_PATTERN.fullmatch(raw_id) else None
            )
            try:
                score = _Score.model_validate(item)
            except ValidationError as error:
                first = error.errors()[0]
                location = ".".join(str(part) for part in first["loc"]) or "score"
                failures.append(
                    RecordFailure(record_id, f"invalid field {location}: {first['type']}")
                )
                continue
            if score.cve not in requested:
                failures.append(RecordFailure(record_id, "score for a CVE that was not requested"))
                continue
            record = EpssRecord(score.cve, score.epss, score.percentile, score.date)
            current = latest.get(record.cve_id)
            if current is None or record.score_date > current.score_date:
                latest[record.cve_id] = record
        next_index = start_index + len(batch)
        # CVEs without a score (for example reserved or very recent ones) stay unknown.
        return SourcePage(
            records=tuple(latest.values()),
            failures=tuple(failures),
            next_start_index=next_index if next_index < total else None,
            total_results=total,
            item_count=len(response.data),
        )


def create_epss_connector(
    settings: Settings,
    session_factory: sessionmaker[Session],
    *,
    transport: httpx2.BaseTransport | None = None,
    retry: RetryPolicy | None = None,
    rate_limiter: MinIntervalRateLimiter | None = None,
    sleep: Callable[[float], None] = time.sleep,
    cve_ids: Callable[[], list[str]] | None = None,
) -> EpssConnector:
    client = JsonSourceClient(
        endpoint=ENDPOINT,
        allowed_hosts=ALLOWED_HOSTS,
        timeout_seconds=REQUEST_TIMEOUT_SECONDS,
        max_response_bytes=MAX_RESPONSE_BYTES,
        rate_limiter=rate_limiter or MinIntervalRateLimiter(REQUEST_INTERVAL_SECONDS),
        retry=retry or RetryPolicy(max_attempts=4, backoff_base=10.0),
        transport=transport,
        sleep=sleep,
    )
    return EpssConnector(client, cve_ids or catalog_cve_ids(session_factory))
