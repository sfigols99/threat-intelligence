"""Request and response contracts for the vulnerability catalog and intelligence sources.

Optional fields are ``null`` when the source did not provide the value: unknown is never
reported as zero, "none" or an empty string.
"""

import uuid
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from threat_intelligence.api.feed_schemas import FeedItemRead
from threat_intelligence.api.patterns import CPE_COMPONENT_PATTERN
from threat_intelligence.api.watchlist_schemas import WatchlistMatchRead
from threat_intelligence.exploitation.models import EpssScore, KevEntry
from threat_intelligence.ingestion.models import IngestionRun
from threat_intelligence.ingestion.status import Freshness, SourceStatus, SyncStatus
from threat_intelligence.vulnerabilities.domain import AssessorType, CvssVersion, Severity
from threat_intelligence.vulnerabilities.models import (
    Vulnerability,
    VulnerabilityAffectedProduct,
    VulnerabilityCvssMetric,
    VulnerabilityReference,
    VulnerabilitySourceRecord,
    VulnerabilityWeakness,
)
from threat_intelligence.vulnerabilities.queries import ProductPreview, VulnerabilitySort

MAX_PAGE_SIZE = 100
# Deep offsets are refused to keep queries bounded; narrow the filters instead.
MAX_RESULT_WINDOW = 10_000


class SeverityFilter(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"


class VulnerabilityListQuery(BaseModel):
    """Query parameters of ``GET /api/v1/vulnerabilities``. Unknown parameters are rejected."""

    model_config = ConfigDict(extra="forbid")

    q: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
        description="CVE identifier or prefix (e.g. CVE-2024-3), or full-text search terms.",
    )
    severity: list[SeverityFilter] = Field(
        default_factory=list,
        max_length=len(SeverityFilter),
        description="Repeatable. 'unknown' matches vulnerabilities without any CVSS score.",
    )
    source: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_-]{0,31}$")
    published_from: AwareDatetime | None = None
    published_to: AwareDatetime | None = None
    modified_from: AwareDatetime | None = None
    modified_to: AwareDatetime | None = None
    include_rejected: bool = False
    cvss_min: Decimal | None = Field(
        default=None,
        ge=0,
        le=10,
        decimal_places=1,
        description="Minimum CVSS base score of the representative assessment (inclusive).",
    )
    cvss_max: Decimal | None = Field(
        default=None,
        ge=0,
        le=10,
        decimal_places=1,
        description="Maximum CVSS base score of the representative assessment (inclusive).",
    )
    vendor: str | None = Field(
        default=None,
        pattern=CPE_COMPONENT_PATTERN,
        description="CPE vendor name (e.g. apache); vulnerable applicability entries only.",
    )
    product: str | None = Field(
        default=None,
        pattern=CPE_COMPONENT_PATTERN,
        description="CPE product name (e.g. http_server); vulnerable applicability entries only.",
    )
    kev: bool | None = Field(
        default=None,
        description="true: listed in the CISA KEV catalog; false: not listed (not evidence of "
        "non-exploitation).",
    )
    epss_min: Decimal | None = Field(
        default=None, ge=0, le=1, description="Minimum EPSS probability (0-1, inclusive)."
    )
    epss_max: Decimal | None = Field(
        default=None, ge=0, le=1, description="Maximum EPSS probability (0-1, inclusive)."
    )
    watchlist: bool = Field(
        default=False, description="Only vulnerabilities matching your technology watchlist."
    )
    sort: VulnerabilitySort = VulnerabilitySort.PUBLISHED_DESC
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=25, ge=1, le=MAX_PAGE_SIZE)

    @field_validator("vendor", "product", mode="before")
    @classmethod
    def _normalize_cpe_component(cls, value: object) -> object:
        # CPE names are lowercase; normalizing lets the exact-match index be used.
        return value.strip().lower() if isinstance(value, str) else value

    @model_validator(mode="after")
    def _check_ranges(self) -> Self:
        for start, end, name in (
            (self.published_from, self.published_to, "published"),
            (self.modified_from, self.modified_to, "modified"),
        ):
            if start is not None and end is not None and start > end:
                raise ValueError(f"{name}_from must not be after {name}_to")
        if (
            self.cvss_min is not None
            and self.cvss_max is not None
            and self.cvss_min > self.cvss_max
        ):
            raise ValueError("cvss_min must not be greater than cvss_max")
        if (
            self.epss_min is not None
            and self.epss_max is not None
            and self.epss_min > self.epss_max
        ):
            raise ValueError("epss_min must not be greater than epss_max")
        if self.page * self.page_size > MAX_RESULT_WINDOW:
            raise ValueError(f"page * page_size must not exceed {MAX_RESULT_WINDOW}")
        return self


def _float(value: Decimal | None) -> float | None:
    return float(value) if value is not None else None


class SeverityRead(BaseModel):
    """The CVSS assessment chosen to represent the vulnerability, with its provenance."""

    rating: Severity
    score: float
    cvss_version: CvssVersion
    vector: str | None
    assessor: str | None
    source: str


class KevRead(BaseModel):
    """CISA KEV listing: confirmed exploitation in the wild, as published by CISA."""

    vulnerability_name: str
    date_added: date
    due_date: date | None
    known_ransomware_use: bool | None = Field(
        description="true when CISA lists known ransomware campaign use; null when unknown."
    )

    @classmethod
    def build(cls, entry: KevEntry) -> Self:
        return cls(
            vulnerability_name=entry.vulnerability_name,
            date_added=entry.date_added,
            due_date=entry.due_date,
            known_ransomware_use=entry.known_ransomware_use,
        )


class EpssRead(BaseModel):
    """FIRST EPSS: a probability of exploitation in the next 30 days. Not a severity."""

    probability: float
    percentile: float
    score_date: date

    @classmethod
    def build(cls, score: EpssScore) -> Self:
        return cls(
            probability=float(score.probability),
            percentile=float(score.percentile),
            score_date=score.score_date,
        )


class ProductRefRead(BaseModel):
    vendor: str
    product: str


class VulnerabilitySummary(BaseModel):
    canonical_id: str
    cve_id: str | None
    title: str | None
    description: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    rejected: bool
    severity: SeverityRead | None = Field(description="null when no source has a CVSS score.")
    sources: list[str]
    products: list[ProductRefRead] = Field(
        default_factory=list,
        description="Up to three CPE vendor/product pairs stated as vulnerable.",
    )
    products_total: int = Field(
        default=0, description="Distinct vulnerable vendor/product pairs (0 when none stated)."
    )
    kev: KevRead | None = Field(
        default=None, description="null when the CVE is not listed in the CISA KEV catalog."
    )
    epss: EpssRead | None = Field(default=None, description="null when no EPSS score is known.")
    watchlist_match: bool = Field(
        default=False,
        description="Matches at least one of your watchlist entries (identifier or text).",
    )
    first_seen_at: datetime
    updated_at: datetime

    @classmethod
    def build(
        cls,
        vulnerability: Vulnerability,
        sources: list[str],
        products: ProductPreview | None = None,
        kev: KevEntry | None = None,
        epss: EpssScore | None = None,
    ) -> Self:
        severity = None
        if (
            vulnerability.severity is not None
            and vulnerability.severity_score is not None
            and vulnerability.severity_cvss_version is not None
            and vulnerability.severity_source is not None
        ):
            severity = SeverityRead(
                rating=Severity(vulnerability.severity),
                score=float(vulnerability.severity_score),
                cvss_version=CvssVersion(vulnerability.severity_cvss_version),
                vector=vulnerability.severity_vector,
                assessor=vulnerability.severity_assessor,
                source=vulnerability.severity_source,
            )
        return cls(
            canonical_id=vulnerability.canonical_id,
            cve_id=vulnerability.cve_id,
            title=vulnerability.title,
            description=vulnerability.description,
            published_at=vulnerability.published_at,
            last_modified_at=vulnerability.last_modified_at,
            rejected=vulnerability.is_rejected,
            severity=severity,
            sources=sources,
            products=[
                ProductRefRead(vendor=ref.vendor, product=ref.product)
                for ref in (products.items if products else [])
            ],
            products_total=products.total if products else 0,
            kev=KevRead.build(kev) if kev is not None and kev.removed_at is None else None,
            epss=EpssRead.build(epss) if epss is not None else None,
            first_seen_at=vulnerability.first_seen_at,
            updated_at=vulnerability.updated_at,
        )


class VulnerabilityPage(BaseModel):
    items: list[VulnerabilitySummary]
    page: int
    page_size: int
    total: int


class CvssMetricRead(BaseModel):
    source: str
    assessor: str | None
    assessor_type: AssessorType | None
    cvss_version: CvssVersion
    vector: str
    base_score: float
    base_severity: Severity | None = Field(description="As stated by the assessor.")
    exploitability_score: float | None
    impact_score: float | None

    @classmethod
    def build(cls, row: VulnerabilityCvssMetric, source: str) -> Self:
        return cls(
            source=source,
            assessor=row.assessor,
            assessor_type=AssessorType(row.assessor_type) if row.assessor_type else None,
            cvss_version=CvssVersion(row.cvss_version),
            vector=row.vector_string,
            base_score=float(row.base_score),
            base_severity=Severity(row.base_severity) if row.base_severity else None,
            exploitability_score=_float(row.exploitability_score),
            impact_score=_float(row.impact_score),
        )


class WeaknessRead(BaseModel):
    source: str
    cwe_id: str
    assessor: str | None
    assessor_type: AssessorType | None

    @classmethod
    def build(cls, row: VulnerabilityWeakness, source: str) -> Self:
        return cls(
            source=source,
            cwe_id=row.cwe_id,
            assessor=row.assessor,
            assessor_type=AssessorType(row.assessor_type) if row.assessor_type else None,
        )


class ReferenceRead(BaseModel):
    source: str
    url: str = Field(description="External link; never fetched by this application.")
    assessor: str | None
    tags: list[str]

    @classmethod
    def build(cls, row: VulnerabilityReference, source: str) -> Self:
        return cls(source=source, url=row.url, assessor=row.assessor, tags=list(row.tags))


class AffectedProductRead(BaseModel):
    source: str
    configuration_index: int
    configuration_operator: Literal["AND", "OR"] | None
    node_index: int
    node_operator: Literal["AND", "OR"] | None
    node_negate: bool
    vulnerable: bool
    cpe: str
    part: str | None
    vendor: str | None
    product: str | None
    version: str | None
    version_start_including: str | None
    version_start_excluding: str | None
    version_end_including: str | None
    version_end_excluding: str | None

    @classmethod
    def build(cls, row: VulnerabilityAffectedProduct, source: str) -> Self:
        return cls(
            source=source,
            configuration_index=row.configuration_index,
            configuration_operator=_operator(row.configuration_operator),
            node_index=row.node_index,
            node_operator=_operator(row.node_operator),
            node_negate=row.node_negate,
            vulnerable=row.vulnerable,
            cpe=row.cpe,
            part=row.part,
            vendor=row.vendor,
            product=row.product,
            version=row.version,
            version_start_including=row.version_start_including,
            version_start_excluding=row.version_start_excluding,
            version_end_including=row.version_end_including,
            version_end_excluding=row.version_end_excluding,
        )


def _operator(value: str | None) -> Literal["AND", "OR"] | None:
    if value == "AND":
        return "AND"
    if value == "OR":
        return "OR"
    return None


class SourceRecordRead(BaseModel):
    """Provenance of one source's record. Source timestamps are as published by the source."""

    source: str
    source_record_id: str
    source_url: str | None
    status: str | None
    assigner: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    rejected: bool
    first_seen_at: datetime
    last_fetched_at: datetime
    last_changed_at: datetime
    attribution: str | None

    @classmethod
    def build(cls, row: VulnerabilitySourceRecord, attribution: str | None) -> Self:
        return cls(
            source=row.source,
            source_record_id=row.source_record_id,
            source_url=row.source_url,
            status=row.source_status,
            assigner=row.assigner,
            published_at=row.published_at,
            last_modified_at=row.last_modified_at,
            rejected=row.is_rejected,
            first_seen_at=row.first_seen_at,
            last_fetched_at=row.last_fetched_at,
            last_changed_at=row.last_changed_at,
            attribution=attribution,
        )


class KevDetailRead(KevRead):
    vendor_project: str
    product: str
    short_description: str
    required_action: str
    notes: str | None
    reference_urls: list[str] = Field(description="URLs from CISA's notes; never fetched.")
    cwes: list[str]
    catalog_version: str | None
    first_seen_at: datetime
    last_changed_at: datetime
    removed_at: datetime | None = Field(
        description="When a complete catalog snapshot stopped listing the entry."
    )
    attribution: str

    @classmethod
    def build_detail(cls, entry: KevEntry, attribution: str) -> Self:
        return cls(
            **KevRead.build(entry).model_dump(),
            vendor_project=entry.vendor_project,
            product=entry.product,
            short_description=entry.short_description,
            required_action=entry.required_action,
            notes=entry.notes,
            reference_urls=list(entry.reference_urls),
            cwes=list(entry.cwes),
            catalog_version=entry.catalog_version,
            first_seen_at=entry.first_seen_at,
            last_changed_at=entry.last_changed_at,
            removed_at=entry.removed_at,
            attribution=attribution,
        )


class EpssDetailRead(EpssRead):
    last_changed_at: datetime
    attribution: str

    @classmethod
    def build_detail(cls, score: EpssScore, attribution: str) -> Self:
        return cls(
            **EpssRead.build(score).model_dump(),
            last_changed_at=score.last_changed_at,
            attribution=attribution,
        )


class VulnerabilityDetailRead(VulnerabilitySummary):
    cvss_metrics: list[CvssMetricRead]
    weaknesses: list[WeaknessRead]
    references: list[ReferenceRead]
    affected_products: list[AffectedProductRead]
    affected_products_total: int
    affected_products_truncated: bool
    source_records: list[SourceRecordRead]
    kev_entry: KevDetailRead | None = Field(
        description="The KEV entry, including one removed from the catalog (see removed_at)."
    )
    epss_score: EpssDetailRead | None
    watchlist_matches: list[WatchlistMatchRead] = Field(
        description="Your watchlist entries this vulnerability matches, with evidence."
    )
    related_intelligence: list[FeedItemRead] = Field(
        description="Recent feed items that mention this CVE identifier."
    )


class FailureSampleRead(BaseModel):
    record_id: str
    reason: str


class IngestionRunRead(BaseModel):
    id: uuid.UUID
    trigger: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    duration_ms: int | None
    window_start: datetime | None
    window_end: datetime | None
    pages_fetched: int
    records_processed: int
    records_created: int
    records_updated: int
    records_unchanged: int
    records_failed: int
    more_work_remaining: bool
    error_code: str | None
    error_message: str | None
    failure_samples: list[FailureSampleRead]

    @classmethod
    def build(cls, run: IngestionRun) -> Self:
        return cls(
            id=run.id,
            trigger=run.trigger,
            status=run.status,
            started_at=run.started_at,
            finished_at=run.finished_at,
            duration_ms=run.duration_ms,
            window_start=run.window_start,
            window_end=run.window_end,
            pages_fetched=run.pages_fetched,
            records_processed=run.records_processed,
            records_created=run.records_created,
            records_updated=run.records_updated,
            records_unchanged=run.records_unchanged,
            records_failed=run.records_failed,
            more_work_remaining=run.more_work_remaining,
            error_code=run.error_code,
            error_message=run.error_message,
            failure_samples=[
                FailureSampleRead.model_validate(sample) for sample in run.failure_samples or []
            ],
        )


class SourceStatusRead(BaseModel):
    source: str
    display_name: str
    kind: Literal["vulnerabilities", "enrichment", "feed"]
    description: str
    enable_variable: str
    enabled: bool
    status: SyncStatus
    freshness: Freshness = Field(
        description="Whether data is current: 'unknown' until the first successful sync."
    )
    synced_through: datetime | None = Field(
        description="Source changes up to this time have been collected."
    )
    sync_interval_seconds: int
    stale_after_seconds: int
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    last_failure_at: datetime | None
    consecutive_failures: int
    record_count: int
    last_run: IngestionRunRead | None
    attribution: str
    terms_url: str

    @classmethod
    def build(cls, status: SourceStatus) -> Self:
        return cls(
            source=status.definition.name,
            display_name=status.definition.display_name,
            kind=status.definition.kind.value,
            description=status.definition.description,
            enable_variable=status.definition.enable_variable,
            enabled=status.enabled,
            status=status.status,
            freshness=status.freshness,
            synced_through=status.synced_through,
            sync_interval_seconds=int(status.sync_interval.total_seconds()),
            stale_after_seconds=int(status.stale_after.total_seconds()),
            last_attempt_at=status.last_attempt_at,
            last_success_at=status.last_success_at,
            last_failure_at=status.last_failure_at,
            consecutive_failures=status.consecutive_failures,
            record_count=status.record_count,
            last_run=IngestionRunRead.build(status.last_run) if status.last_run else None,
            attribution=status.definition.attribution,
            terms_url=status.definition.terms_url,
        )


class SourceDetailRead(SourceStatusRead):
    recent_runs: list[IngestionRunRead]
