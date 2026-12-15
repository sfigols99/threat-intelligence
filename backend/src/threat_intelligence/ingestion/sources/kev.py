"""CISA Known Exploited Vulnerabilities (KEV) catalog connector.

KEV is published as one JSON document listing every entry (a snapshot source): each run
reads the whole catalog in a single request and the window is ignored. Entries are
validated independently against the published schema
(https://github.com/cisagov/kev-data, ``known_exploited_vulnerabilities_schema.json``).

Endpoints, both fixed in code (no URL is derived from data):

* ``github`` (default): CISA's official mirror, cisagov/kev-data on GitHub, which CISA
  updates shortly after the canonical catalog.
* ``cisa``: the feed file on www.cisa.gov.

License: CC0 1.0 (https://github.com/cisagov/kev-data/blob/develop/LICENSE). Use does not
imply endorsement by CISA or DHS, and the CISA logo and DHS seal are not used.
"""

import time
from collections.abc import Callable
from datetime import date, timedelta
from typing import Any, Literal

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from threat_intelligence.config import Settings
from threat_intelligence.exploitation.domain import KevRecord
from threat_intelligence.ingestion.connector import (
    MalformedResponseError,
    RecordFailure,
    SourcePage,
    SyncWindow,
)
from threat_intelligence.ingestion.http import JsonSourceClient, MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.ingestion.sanitize import clean_text, strip_nul, urls_in_text
from threat_intelligence.vulnerabilities.domain import CVE_ID_PATTERN

SOURCE_NAME = "cisa_kev"
DISPLAY_NAME = "CISA Known Exploited Vulnerabilities"
TERMS_URL = "https://github.com/cisagov/kev-data/blob/develop/LICENSE"
ATTRIBUTION = (
    "Contains data from the CISA Known Exploited Vulnerabilities Catalog (CC0 1.0). "
    "Use does not imply endorsement by CISA or DHS."
)
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

KevEndpoint = Literal["github", "cisa"]
ENDPOINTS: dict[KevEndpoint, tuple[str, frozenset[str]]] = {
    "github": (
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
        frozenset({"raw.githubusercontent.com"}),
    ),
    "cisa": (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        frozenset({"www.cisa.gov"}),
    ),
}

# The catalog is read whole; the window only drives checkpoints and freshness.
MAX_WINDOW = timedelta(days=36_500)
WINDOW_OVERLAP = timedelta(0)
INITIAL_WINDOW = timedelta(days=1)
REQUEST_INTERVAL_SECONDS = 1.0
REQUEST_TIMEOUT_SECONDS = 60.0
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 50_000
MAX_REFERENCE_URLS = 50


class _KevModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class _Catalog(_KevModel):
    catalog_version: str | None = Field(default=None, alias="catalogVersion", max_length=32)
    count: int = Field(ge=0)
    vulnerabilities: list[Any] = Field(max_length=MAX_ENTRIES)


class _Entry(_KevModel):
    cve_id: str = Field(alias="cveID", max_length=32)
    vendor_project: str = Field(alias="vendorProject", min_length=1, max_length=255)
    product: str = Field(min_length=1, max_length=255)
    vulnerability_name: str = Field(alias="vulnerabilityName", min_length=1, max_length=1000)
    date_added: date = Field(alias="dateAdded")
    short_description: str = Field(alias="shortDescription", min_length=1, max_length=10_000)
    required_action: str = Field(alias="requiredAction", min_length=1, max_length=10_000)
    due_date: date | None = Field(default=None, alias="dueDate")
    known_ransomware_campaign_use: str | None = Field(
        default=None, alias="knownRansomwareCampaignUse", max_length=32
    )
    notes: str | None = Field(default=None, max_length=20_000)
    cwes: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("cve_id")
    @classmethod
    def _cve_id(cls, value: str) -> str:
        if not CVE_ID_PATTERN.fullmatch(value):
            raise ValueError("not a CVE identifier")
        return value

    @field_validator("date_added", "due_date", mode="before")
    @classmethod
    def _iso_date(cls, value: object) -> object:
        # The schema specifies "YYYY-MM-DD" strings; reject numbers and other formats.
        if value is None or value == "":
            return None
        if not isinstance(value, str) or len(value) != 10:
            raise ValueError("date must be YYYY-MM-DD")
        return value

    @field_validator("cwes")
    @classmethod
    def _cwes(cls, values: list[str]) -> list[str]:
        return [value for value in values if isinstance(value, str) and len(value) <= 16]


def _required(value: str | None, field_name: str) -> str:
    cleaned = clean_text(value)
    if cleaned is None:
        raise ValueError(f"{field_name} is empty")
    return cleaned


def normalize_entry(item: object, catalog_version: str | None) -> KevRecord:
    """Normalize one catalog entry. Raises ValueError with a reason free of source content."""
    try:
        entry = _Entry.model_validate(item)
    except ValidationError as error:
        first = error.errors()[0]
        location = ".".join(str(part) for part in first["loc"]) or "entry"
        raise ValueError(f"invalid field {location}: {first['type']}") from None
    notes = clean_text(entry.notes)
    ransomware = (entry.known_ransomware_campaign_use or "").strip().lower()
    record = KevRecord(
        cve_id=entry.cve_id,
        vendor_project=_required(entry.vendor_project, "vendorProject"),
        product=_required(entry.product, "product"),
        vulnerability_name=_required(entry.vulnerability_name, "vulnerabilityName"),
        short_description=_required(entry.short_description, "shortDescription"),
        required_action=_required(entry.required_action, "requiredAction"),
        notes=notes,
        date_added=entry.date_added,
        due_date=entry.due_date,
        # "Unknown" means CISA has no information: it stays unknown, never "no".
        known_ransomware_use=True if ransomware == "known" else None,
        reference_urls=urls_in_text(notes, MAX_REFERENCE_URLS),
        cwes=tuple(dict.fromkeys(cwe.strip() for cwe in entry.cwes if cwe.strip())),
        catalog_version=catalog_version,
        raw=strip_nul(item),
    )
    return record


def safe_record_id(item: object) -> str | None:
    value = item.get("cveID") if isinstance(item, dict) else None
    return value if isinstance(value, str) and CVE_ID_PATTERN.fullmatch(value) else None


class KevConnector:
    name = SOURCE_NAME
    display_name = DISPLAY_NAME
    attribution = ATTRIBUTION
    terms_url = TERMS_URL
    max_window = MAX_WINDOW
    window_overlap = WINDOW_OVERLAP

    def __init__(self, client: JsonSourceClient) -> None:
        self._client = client

    def close(self) -> None:
        self._client.close()

    def fetch_page(self, window: SyncWindow, start_index: int) -> SourcePage[KevRecord]:
        """Read the whole catalog. ``window`` and ``start_index`` do not narrow a snapshot."""
        payload = self._client.get_json({})
        try:
            catalog = _Catalog.model_validate(payload)
        except ValidationError:
            raise MalformedResponseError("response does not match the KEV catalog format") from None
        catalog_version = clean_text(catalog.catalog_version)
        records: list[KevRecord] = []
        failures: list[RecordFailure] = []
        seen: set[str] = set()
        for item in catalog.vulnerabilities:
            record_id = safe_record_id(item)
            try:
                record = normalize_entry(item, catalog_version)
            except ValueError as error:
                failures.append(RecordFailure(record_id, str(error)[:200]))
                continue
            if record.cve_id in seen:
                failures.append(RecordFailure(record.cve_id, "duplicate entry in catalog"))
                continue
            seen.add(record.cve_id)
            records.append(record)
        item_count = len(catalog.vulnerabilities)
        return SourcePage(
            records=tuple(records),
            failures=tuple(failures),
            next_start_index=None,
            total_results=item_count,
            item_count=item_count,
            # Only a catalog whose declared count matches what was received is treated as
            # complete, so a truncated document can never mark entries as removed.
            complete_snapshot=catalog.count == item_count,
        )


def create_kev_connector(
    settings: Settings,
    *,
    transport: httpx2.BaseTransport | None = None,
    retry: RetryPolicy | None = None,
    rate_limiter: MinIntervalRateLimiter | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> KevConnector:
    endpoint, hosts = ENDPOINTS[settings.kev_endpoint]
    client = JsonSourceClient(
        endpoint=endpoint,
        allowed_hosts=hosts,
        timeout_seconds=REQUEST_TIMEOUT_SECONDS,
        max_response_bytes=MAX_RESPONSE_BYTES,
        rate_limiter=rate_limiter or MinIntervalRateLimiter(REQUEST_INTERVAL_SECONDS),
        retry=retry or RetryPolicy(max_attempts=4, backoff_base=10.0),
        transport=transport,
        sleep=sleep,
    )
    return KevConnector(client)
