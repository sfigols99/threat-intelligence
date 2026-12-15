"""Source-agnostic vulnerability records.

Connectors translate source data into these types; the store persists them. Nothing here
knows about a particular source. Optional values are ``None`` when the source did not
provide them: unknown is never replaced by a default such as a zero score.
"""

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$")
CWE_ID_PATTERN = re.compile(r"^(CWE-\d{1,6}|NVD-CWE-[A-Za-z]{1,32})$")
CANONICAL_ID_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9._:-]{0,63}$")


class Severity(StrEnum):
    """Qualitative CVSS severity ratings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class CvssVersion(StrEnum):
    V2_0 = "2.0"
    V3_0 = "3.0"
    V3_1 = "3.1"
    V4_0 = "4.0"


# Newer CVSS versions are preferred when one metric has to represent a vulnerability.
CVSS_VERSION_PREFERENCE: tuple[CvssVersion, ...] = (
    CvssVersion.V4_0,
    CvssVersion.V3_1,
    CvssVersion.V3_0,
    CvssVersion.V2_0,
)


class AssessorType(StrEnum):
    """Whether a score comes from the source's own analysis or from a third party (e.g. a CNA)."""

    PRIMARY = "primary"
    SECONDARY = "secondary"


@dataclass(frozen=True, slots=True)
class CvssMetric:
    version: CvssVersion
    vector: str
    base_score: Decimal
    # As stated by the assessor; None when the source omitted it.
    base_severity: Severity | None
    assessor: str | None
    assessor_type: AssessorType | None
    exploitability_score: Decimal | None = None
    impact_score: Decimal | None = None

    def effective_severity(self) -> Severity:
        """The stated severity, or the rating the CVSS specification assigns to the score."""
        return self.base_severity or severity_for_score(self.version, self.base_score)


@dataclass(frozen=True, slots=True)
class Weakness:
    cwe_id: str
    assessor: str | None
    assessor_type: AssessorType | None


@dataclass(frozen=True, slots=True)
class Reference:
    url: str
    assessor: str | None
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AffectedProduct:
    """One CPE match of an applicability configuration, flattened with its position.

    ``configuration_index``, ``node_index`` and the operators preserve the configuration
    tree, so AND/OR combinations can be reconstructed. Version bounds are kept verbatim.
    """

    configuration_index: int
    configuration_operator: str | None
    node_index: int
    node_operator: str | None
    node_negate: bool
    vulnerable: bool
    cpe: str
    match_criteria_id: str | None
    part: str | None
    vendor: str | None
    product: str | None
    version: str | None
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    # CPE target_sw: the environment the product runs in (e.g. node.js); None if any/NA.
    target_software: str | None = None


@dataclass(frozen=True, slots=True)
class SourceVulnerability:
    """A vulnerability as reported by one source, normalized but otherwise unmodified."""

    source: str
    source_record_id: str
    canonical_id: str
    cve_id: str | None
    source_url: str | None
    source_status: str | None
    assigner: str | None
    title: str | None
    description: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    is_rejected: bool
    raw: Mapping[str, Any]
    cvss_metrics: tuple[CvssMetric, ...] = ()
    weaknesses: tuple[Weakness, ...] = ()
    references: tuple[Reference, ...] = ()
    affected_products: tuple[AffectedProduct, ...] = ()
    content_hash: str = field(init=False)

    def __post_init__(self) -> None:
        if not CANONICAL_ID_PATTERN.fullmatch(self.canonical_id):
            raise ValueError("invalid canonical identifier")
        if self.cve_id is not None and not CVE_ID_PATTERN.fullmatch(self.cve_id):
            raise ValueError("invalid CVE identifier")
        for value in (self.published_at, self.last_modified_at):
            if value is not None and value.tzinfo is None:
                raise ValueError("timestamps must be timezone-aware")
        object.__setattr__(self, "content_hash", content_hash(self.raw))


def content_hash(raw: Mapping[str, Any]) -> str:
    """Stable digest of a source payload, used to detect changed records."""
    encoded = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def severity_for_score(version: CvssVersion, score: Decimal) -> Severity:
    """Qualitative rating defined by the CVSS specification for a base score.

    CVSS v2 defines no "none" or "critical" ratings; NVD's v2 scale is used for it.
    """
    if version == CvssVersion.V2_0:
        if score < Decimal("4.0"):
            return Severity.LOW
        return Severity.MEDIUM if score < Decimal("7.0") else Severity.HIGH
    if score == 0:
        return Severity.NONE
    if score < Decimal("4.0"):
        return Severity.LOW
    if score < Decimal("7.0"):
        return Severity.MEDIUM
    return Severity.HIGH if score < Decimal("9.0") else Severity.CRITICAL


@dataclass(frozen=True, slots=True)
class AttributedMetric:
    """A CVSS metric together with the ingestion source that supplied it."""

    source: str
    metric: CvssMetric


def select_display_metric(
    metrics: Iterable[AttributedMetric], source_priority: Mapping[str, int]
) -> AttributedMetric | None:
    """Pick the metric that represents a vulnerability's severity in lists and filters.

    Rule: newest CVSS version first; within a version, a primary assessment before a
    secondary one; then source priority; then the remaining fields for determinism. All
    metrics stay stored and visible: this choice never overwrites another assessment.
    """
    version_rank = {version: rank for rank, version in enumerate(CVSS_VERSION_PREFERENCE)}

    def key(item: AttributedMetric) -> tuple[int, int, int, str, str, str]:
        metric = item.metric
        return (
            version_rank[metric.version],
            0 if metric.assessor_type == AssessorType.PRIMARY else 1,
            source_priority.get(item.source, len(source_priority)),
            item.source,
            metric.assessor or "",
            metric.vector,
        )

    return min(metrics, key=key, default=None)
