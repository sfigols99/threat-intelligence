"""NVD CVE API 2.0 connector.

Fetches CVE records by last-modification window (``lastModStartDate``/``lastModEndDate``)
with ``startIndex`` pagination, and normalizes each record independently: a malformed
record is reported as a failure without affecting the rest of the page.

Rejected CVEs are fetched (``noRejected`` is not used) so that a CVE rejected after it
was stored is updated rather than silently kept as valid.

NVD terms of use require the notice in :data:`ATTRIBUTION`. NVD data is not endorsed
or certified by NVD through this product.
"""

import logging
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from threat_intelligence.config import Settings
from threat_intelligence.ingestion.connector import (
    IncompleteResponseError,
    MalformedResponseError,
    RecordFailure,
    ResponseTooLargeError,
    SourcePage,
    SyncWindow,
)
from threat_intelligence.ingestion.http import (
    JsonSourceClient,
    MinIntervalRateLimiter,
    RetryPolicy,
)
from threat_intelligence.vulnerabilities.domain import (
    CVE_ID_PATTERN,
    CWE_ID_PATTERN,
    AffectedProduct,
    AssessorType,
    CvssMetric,
    CvssVersion,
    Reference,
    Severity,
    SourceVulnerability,
    Weakness,
)

logger = logging.getLogger(__name__)

SOURCE_NAME = "nvd"
DISPLAY_NAME = "NIST National Vulnerability Database (CVE API 2.0)"
ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ALLOWED_HOSTS = frozenset({"services.nvd.nist.gov"})
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"
TERMS_URL = "https://nvd.nist.gov/developers/terms-of-use"
ATTRIBUTION = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
API_KEY_HEADER = "apiKey"

# The API rejects date ranges longer than 120 consecutive days.
MAX_WINDOW = timedelta(days=120)
WINDOW_OVERLAP = timedelta(hours=1)
# Public rate limits: 5 requests per rolling 30 s without a key, 50 with one.
REQUEST_INTERVAL_WITHOUT_KEY = 6.0
REQUEST_INTERVAL_WITH_KEY = 1.0
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MIN_RESULTS_PER_PAGE = 50
MAX_ITEMS_PER_PAGE = 2000

MAX_TEXT_LENGTH = 100_000
MAX_AFFECTED_PRODUCTS = 100_000
MAX_URL_LENGTH = 2048
MAX_TAG_LENGTH = 64

_METRIC_VERSIONS: Mapping[str, CvssVersion] = {
    "cvssMetricV40": CvssVersion.V4_0,
    "cvssMetricV31": CvssVersion.V3_1,
    "cvssMetricV30": CvssVersion.V3_0,
    "cvssMetricV2": CvssVersion.V2_0,
}
_SEVERITIES = {severity.value.upper(): severity for severity in Severity}
_SCORE_STEP = Decimal("0.1")


class RecordValidationError(ValueError):
    def __init__(self, record_id: str | None, reason: str) -> None:
        super().__init__(reason)
        self.record_id = record_id
        self.reason = reason


# --- Response schema (only the fields this connector uses; unknown fields are ignored) ---


class _NvdModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class _LangString(_NvdModel):
    lang: str = Field(max_length=16)
    value: str = Field(max_length=MAX_TEXT_LENGTH)


class _CvssData(_NvdModel):
    version: str = Field(max_length=8)
    vector_string: str = Field(alias="vectorString", min_length=1, max_length=512)
    base_score: float = Field(alias="baseScore", ge=0, le=10)
    base_severity: str | None = Field(default=None, alias="baseSeverity", max_length=16)


class _CvssMetric(_NvdModel):
    source: str | None = Field(default=None, max_length=255)
    type: str | None = Field(default=None, max_length=16)
    cvss_data: _CvssData = Field(alias="cvssData")
    # CVSS v2 metrics carry the severity outside cvssData.
    base_severity: str | None = Field(default=None, alias="baseSeverity", max_length=16)
    exploitability_score: float | None = Field(
        default=None, alias="exploitabilityScore", ge=0, le=10
    )
    impact_score: float | None = Field(default=None, alias="impactScore", ge=0, le=10)


class _Metrics(_NvdModel):
    v40: list[_CvssMetric] = Field(default_factory=list, alias="cvssMetricV40", max_length=100)
    v31: list[_CvssMetric] = Field(default_factory=list, alias="cvssMetricV31", max_length=100)
    v30: list[_CvssMetric] = Field(default_factory=list, alias="cvssMetricV30", max_length=100)
    v2: list[_CvssMetric] = Field(default_factory=list, alias="cvssMetricV2", max_length=100)

    def by_key(self) -> Iterator[tuple[str, list[_CvssMetric]]]:
        yield "cvssMetricV40", self.v40
        yield "cvssMetricV31", self.v31
        yield "cvssMetricV30", self.v30
        yield "cvssMetricV2", self.v2


class _Weakness(_NvdModel):
    source: str | None = Field(default=None, max_length=255)
    type: str | None = Field(default=None, max_length=16)
    description: list[_LangString] = Field(default_factory=list, max_length=200)


class _CpeMatch(_NvdModel):
    vulnerable: bool
    criteria: str = Field(min_length=1, max_length=1024)
    match_criteria_id: str | None = Field(default=None, alias="matchCriteriaId", max_length=64)
    version_start_including: str | None = Field(
        default=None, alias="versionStartIncluding", max_length=255
    )
    version_start_excluding: str | None = Field(
        default=None, alias="versionStartExcluding", max_length=255
    )
    version_end_including: str | None = Field(
        default=None, alias="versionEndIncluding", max_length=255
    )
    version_end_excluding: str | None = Field(
        default=None, alias="versionEndExcluding", max_length=255
    )


class _Node(_NvdModel):
    operator: str | None = Field(default=None, max_length=8)
    negate: bool = False
    cpe_match: list[_CpeMatch] = Field(
        default_factory=list, alias="cpeMatch", max_length=MAX_AFFECTED_PRODUCTS
    )


class _Configuration(_NvdModel):
    operator: str | None = Field(default=None, max_length=8)
    nodes: list[_Node] = Field(default_factory=list, max_length=10_000)


class _Reference(_NvdModel):
    url: str = Field(max_length=10_000)
    source: str | None = Field(default=None, max_length=255)
    tags: list[str] = Field(default_factory=list, max_length=100)


class _Cve(_NvdModel):
    id: str = Field(max_length=32)
    source_identifier: str | None = Field(default=None, alias="sourceIdentifier", max_length=255)
    published: datetime | None = None
    last_modified: datetime | None = Field(default=None, alias="lastModified")
    vuln_status: str | None = Field(default=None, alias="vulnStatus", max_length=64)
    descriptions: list[_LangString] = Field(default_factory=list, max_length=100)
    metrics: _Metrics = Field(default_factory=_Metrics)
    weaknesses: list[_Weakness] = Field(default_factory=list, max_length=200)
    configurations: list[_Configuration] = Field(default_factory=list, max_length=10_000)
    references: list[_Reference] = Field(default_factory=list, max_length=10_000)

    @field_validator("id")
    @classmethod
    def _cve_id(cls, value: str) -> str:
        if not CVE_ID_PATTERN.fullmatch(value):
            raise ValueError("not a CVE identifier")
        return value

    @field_validator("published", "last_modified", mode="before")
    @classmethod
    def _timestamp(cls, value: object) -> object:
        # NVD timestamps are UTC and usually carry no offset; reject numeric epochs.
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("timestamp must be an ISO 8601 string")
        parsed = datetime.fromisoformat(value)
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


class _Page(_NvdModel):
    results_per_page: int = Field(alias="resultsPerPage", ge=0)
    start_index: int = Field(alias="startIndex", ge=0)
    total_results: int = Field(alias="totalResults", ge=0)
    vulnerabilities: list[Any] = Field(default_factory=list, max_length=MAX_ITEMS_PER_PAGE)


# --- Normalization -------------------------------------------------------------------


def normalize_item(item: object) -> SourceVulnerability:
    """Normalize one element of the ``vulnerabilities`` array.

    Raises :class:`RecordValidationError` with a reason that contains no source content.
    """
    raw = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(raw, dict):
        raise RecordValidationError(None, "item has no cve object")
    record_id = _safe_record_id(raw.get("id"))
    try:
        cve = _Cve.model_validate(raw)
    except ValidationError as error:
        first = error.errors()[0]
        location = ".".join(str(part) for part in first["loc"]) or "record"
        raise RecordValidationError(
            record_id, f"invalid field {location}: {first['type']}"
        ) from None
    except ValueError:
        raise RecordValidationError(record_id, "invalid record") from None

    affected = _affected_products(cve.configurations)
    if len(affected) > MAX_AFFECTED_PRODUCTS:
        raise RecordValidationError(record_id, "too many affected product entries")
    status = _clean_text(cve.vuln_status)
    try:
        return SourceVulnerability(
            source=SOURCE_NAME,
            source_record_id=cve.id,
            canonical_id=cve.id,
            cve_id=cve.id,
            source_url=DETAIL_URL.format(cve_id=cve.id),
            source_status=status,
            assigner=_clean_text(cve.source_identifier),
            # NVD records have no title; it stays unknown rather than being invented.
            title=None,
            description=_english(cve.descriptions),
            published_at=cve.published,
            last_modified_at=cve.last_modified,
            is_rejected=status is not None and status.lower() == "rejected",
            raw=_strip_nul(raw),
            cvss_metrics=_cvss_metrics(cve.metrics),
            weaknesses=_weaknesses(cve.weaknesses),
            references=_references(cve.references),
            affected_products=tuple(affected),
        )
    except ValueError:
        raise RecordValidationError(record_id, "invalid record") from None


def _safe_record_id(value: object) -> str | None:
    """Only well-formed CVE identifiers are echoed into logs and failure samples."""
    return value if isinstance(value, str) and CVE_ID_PATTERN.fullmatch(value) else None


def _clean_text(value: str | None) -> str | None:
    """Remove NUL and other control characters (except tab/newlines); empty means unknown."""
    if value is None:
        return None
    cleaned = "".join(ch for ch in value if ch in "\t\n\r" or ord(ch) >= 32).strip()
    return cleaned or None


def _strip_nul(value: Any) -> Any:
    """PostgreSQL cannot store U+0000 in text or JSONB; drop it from the stored payload."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [_strip_nul(item) for item in value]
    if isinstance(value, dict):
        return {_strip_nul(key): _strip_nul(item) for key, item in value.items()}
    return value


def _english(values: Sequence[_LangString]) -> str | None:
    for item in values:
        if item.lang.lower() == "en":
            return _clean_text(item.value)
    return None


def _assessor_type(value: str | None) -> AssessorType | None:
    if value is None:
        return None
    try:
        return AssessorType(value.lower())
    except ValueError:
        return None


def _score(value: float | None) -> Decimal | None:
    if value is None:
        return None
    try:
        score = Decimal(str(value))
    except InvalidOperation:
        return None
    # CVSS scores have one decimal place; anything else is not a valid score.
    return score if score == score.quantize(_SCORE_STEP) else None


def _cvss_metrics(metrics: _Metrics) -> tuple[CvssMetric, ...]:
    result: list[CvssMetric] = []
    seen: set[tuple[str, str, str | None, str | None]] = set()
    for key, items in metrics.by_key():
        expected = _METRIC_VERSIONS[key]
        for item in items:
            data = item.cvss_data
            base_score = _score(data.base_score)
            if data.version != expected.value or base_score is None:
                logger.debug("skipping CVSS metric with unexpected version or score")
                continue
            severity_text = data.base_severity or item.base_severity
            metric = CvssMetric(
                version=expected,
                vector=data.vector_string,
                base_score=base_score,
                base_severity=_SEVERITIES.get(severity_text.upper()) if severity_text else None,
                assessor=_clean_text(item.source),
                assessor_type=_assessor_type(item.type),
                exploitability_score=_score(item.exploitability_score),
                impact_score=_score(item.impact_score),
            )
            identity = (metric.version.value, metric.vector, metric.assessor, item.type)
            if identity not in seen:
                seen.add(identity)
                result.append(metric)
    return tuple(result)


def _weaknesses(weaknesses: Sequence[_Weakness]) -> tuple[Weakness, ...]:
    result: list[Weakness] = []
    seen: set[tuple[str, str | None, AssessorType | None]] = set()
    for weakness in weaknesses:
        assessor = _clean_text(weakness.source)
        assessor_type = _assessor_type(weakness.type)
        for description in weakness.description:
            value = description.value.strip()
            if description.lang.lower() != "en" or not CWE_ID_PATTERN.fullmatch(value):
                continue
            identity = (value, assessor, assessor_type)
            if identity not in seen:
                seen.add(identity)
                result.append(Weakness(value, assessor, assessor_type))
    return tuple(result)


def _valid_url(url: str) -> bool:
    lowered = url.lower()
    return (
        len(url) <= MAX_URL_LENGTH
        and lowered.startswith(("https://", "http://"))
        and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)
    )


def _references(references: Sequence[_Reference]) -> tuple[Reference, ...]:
    result: list[Reference] = []
    seen: set[tuple[str, str | None]] = set()
    for reference in references:
        url = reference.url.strip()
        if not _valid_url(url):
            # Kept in the raw payload, but never exposed as a link (e.g. javascript: URLs).
            logger.debug("skipping reference with unsupported URL")
            continue
        assessor = _clean_text(reference.source)
        tags = tuple(
            tag
            for tag in (_clean_text(tag) for tag in reference.tags)
            if tag and len(tag) <= MAX_TAG_LENGTH
        )
        if (url, assessor) not in seen:
            seen.add((url, assessor))
            result.append(Reference(url=url, assessor=assessor, tags=tags))
    return tuple(result)


def _operator(value: str | None) -> Literal["AND", "OR"] | None:
    if value is None:
        return None
    upper = value.upper()
    if upper == "AND":
        return "AND"
    if upper == "OR":
        return "OR"
    return None


def _affected_products(configurations: Sequence[_Configuration]) -> list[AffectedProduct]:
    result: list[AffectedProduct] = []
    for configuration_index, configuration in enumerate(configurations):
        for node_index, node in enumerate(configuration.nodes):
            for match in node.cpe_match:
                part, vendor, product, version = parse_cpe23(match.criteria)
                result.append(
                    AffectedProduct(
                        configuration_index=configuration_index,
                        configuration_operator=_operator(configuration.operator),
                        node_index=node_index,
                        node_operator=_operator(node.operator),
                        node_negate=node.negate,
                        vulnerable=match.vulnerable,
                        cpe=match.criteria,
                        match_criteria_id=match.match_criteria_id,
                        part=part,
                        vendor=vendor,
                        product=product,
                        version=version,
                        version_start_including=match.version_start_including,
                        version_start_excluding=match.version_start_excluding,
                        version_end_including=match.version_end_including,
                        version_end_excluding=match.version_end_excluding,
                    )
                )
                if len(result) > MAX_AFFECTED_PRODUCTS:
                    return result
    return result


def parse_cpe23(cpe: str) -> tuple[str | None, str | None, str | None, str | None]:
    """Split a CPE 2.3 formatted string into part, vendor, product and version.

    Values are returned verbatim (including CPE escapes and the ``*``/``-`` logical
    values). Anything that is not a well-formed 13-component CPE 2.3 string yields Nones.
    """
    if not cpe.startswith("cpe:2.3:"):
        return None, None, None, None
    components: list[str] = []
    current: list[str] = []
    escaped = False
    for char in cpe:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            current.append(char)
            escaped = True
        elif char == ":":
            components.append("".join(current))
            current = []
        else:
            current.append(char)
    components.append("".join(current))
    if len(components) != 13 or components[2] not in {"a", "o", "h", "*", "-"}:
        return None, None, None, None
    part, vendor, product, version = components[2:6]
    return part, vendor or None, product or None, version or None


def format_timestamp(value: datetime) -> str:
    """Extended ISO 8601 with milliseconds and an explicit UTC offset."""
    utc = value.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}+00:00"


# --- Connector -----------------------------------------------------------------------


class NvdConnector:
    name = SOURCE_NAME
    display_name = DISPLAY_NAME
    attribution = ATTRIBUTION
    terms_url = TERMS_URL
    max_window = MAX_WINDOW
    window_overlap = WINDOW_OVERLAP

    def __init__(self, client: JsonSourceClient, results_per_page: int) -> None:
        self._client = client
        self.results_per_page = results_per_page

    def close(self) -> None:
        self._client.close()

    def fetch_page(self, window: SyncWindow, start_index: int) -> SourcePage[SourceVulnerability]:
        """Fetch one page, retrying a page that ends the results early.

        An empty page before ``totalResults`` is reached is retried at the same position
        with bounded backoff. If it persists, :class:`IncompleteResponseError` is raised
        so that the engine keeps its checkpoint instead of closing the window.
        """
        if window.end - window.start > MAX_WINDOW:
            raise ValueError("window exceeds the NVD maximum date range")
        attempts = self._client.retry.max_attempts
        for attempt in range(1, attempts + 1):
            payload = self._request(window, start_index)
            try:
                return self._parse_page(payload, start_index)
            except IncompleteResponseError as error:
                if attempt == attempts:
                    raise IncompleteResponseError(f"{error} (after {attempt} attempts)") from None
                delay = self._client.backoff(attempt)
                logger.warning(
                    "NVD returned an empty page before the end of the results; retrying",
                    extra={
                        "start_index": start_index,
                        "attempt": attempt,
                        "max_attempts": attempts,
                        "retry_in_seconds": round(delay, 2),
                    },
                )
        raise AssertionError("unreachable")  # pragma: no cover

    def _request(self, window: SyncWindow, start_index: int) -> Any:
        while True:
            params: dict[str, str | int] = {
                "lastModStartDate": format_timestamp(window.start),
                "lastModEndDate": format_timestamp(window.end),
                "startIndex": start_index,
                "resultsPerPage": self.results_per_page,
            }
            try:
                return self._client.get_json(params)
            except ResponseTooLargeError:
                # Retry the same position with smaller pages rather than stalling forever.
                if self.results_per_page <= MIN_RESULTS_PER_PAGE:
                    raise
                self.results_per_page = max(MIN_RESULTS_PER_PAGE, self.results_per_page // 2)
                logger.warning(
                    "NVD response too large; reducing page size",
                    extra={"results_per_page": self.results_per_page},
                )

    def _parse_page(self, payload: Any, start_index: int) -> SourcePage[SourceVulnerability]:
        try:
            page = _Page.model_validate(payload)
        except ValidationError:
            raise MalformedResponseError("response does not match the CVE API format") from None
        if page.start_index != start_index:
            raise MalformedResponseError("response start index does not match the request")

        records: list[SourceVulnerability] = []
        failures: list[RecordFailure] = []
        for item in page.vulnerabilities:
            try:
                records.append(normalize_item(item))
            except RecordValidationError as error:
                failures.append(RecordFailure(error.record_id, error.reason))
        item_count = len(page.vulnerabilities)
        if item_count == 0 and start_index < page.total_results:
            # Closing the window here would advance the cursor past unread records.
            raise IncompleteResponseError(
                "the source returned no records before the end of the result set"
            )
        next_index = start_index + item_count
        # An empty page at or past the end (including an empty window) completes it.
        done = next_index >= page.total_results
        return SourcePage(
            records=tuple(records),
            failures=tuple(failures),
            next_start_index=None if done else next_index,
            total_results=page.total_results,
            item_count=item_count,
        )


def create_nvd_connector(
    settings: Settings,
    *,
    transport: httpx2.BaseTransport | None = None,
    rate_limiter: MinIntervalRateLimiter | None = None,
    retry: RetryPolicy | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> NvdConnector:
    api_key = settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
    interval = REQUEST_INTERVAL_WITH_KEY if api_key else REQUEST_INTERVAL_WITHOUT_KEY
    client = JsonSourceClient(
        endpoint=ENDPOINT,
        allowed_hosts=ALLOWED_HOSTS,
        timeout_seconds=settings.nvd_request_timeout_seconds,
        max_response_bytes=MAX_RESPONSE_BYTES,
        rate_limiter=rate_limiter or MinIntervalRateLimiter(interval),
        retry=retry or RetryPolicy(max_attempts=settings.nvd_max_attempts),
        headers={API_KEY_HEADER: api_key} if api_key else None,
        transport=transport,
        sleep=sleep,
    )
    return NvdConnector(client, settings.nvd_results_per_page)
