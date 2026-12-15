"""Persistence models for the vulnerability catalog.

``vulnerabilities`` holds one row per canonical identity with consolidated, display-ready
fields. Everything a source reported lives in ``vulnerability_source_records`` and its
child tables, keyed by source, so different sources never overwrite each other and every
value keeps its provenance.
"""

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, TSVECTOR
from sqlalchemy.orm import Mapped, mapped_column

from threat_intelligence.db import Base

SEVERITY_VALUES = "('critical', 'high', 'medium', 'low', 'none')"
CVSS_VERSION_VALUES = "('2.0', '3.0', '3.1', '4.0')"
ASSESSOR_TYPE_VALUES = "('primary', 'secondary')"
OPERATOR_VALUES = "('AND', 'OR')"
SCORE = Numeric(3, 1)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        CheckConstraint(
            "canonical_id ~ '^[A-Z0-9][A-Z0-9._:-]{0,63}$'", name="canonical_id_format"
        ),
        CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'", name="cve_id_format"),
        CheckConstraint(f"severity IN {SEVERITY_VALUES}", name="severity"),
        CheckConstraint("severity_score BETWEEN 0 AND 10", name="severity_score_range"),
        CheckConstraint(
            f"severity_cvss_version IN {CVSS_VERSION_VALUES}", name="severity_cvss_version"
        ),
        # Either all severity provenance fields are set, or none is.
        CheckConstraint(
            "(severity IS NULL) = (severity_score IS NULL)"
            " AND (severity IS NULL) = (severity_cvss_version IS NULL)"
            " AND (severity IS NULL) = (severity_source IS NULL)",
            name="severity_provenance",
        ),
        Index("ix_vulnerabilities_search_vector", "search_vector", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    canonical_id: Mapped[str] = mapped_column(String(64), unique=True)
    cve_id: Mapped[str | None] = mapped_column(String(32), unique=True)
    title: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None] = mapped_column(index=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(index=True)
    is_rejected: Mapped[bool] = mapped_column(default=False, server_default=text("false"))

    # The metric chosen to represent this vulnerability (see domain.select_display_metric),
    # with its provenance. NULL means no source has published a CVSS score: unknown.
    severity: Mapped[str | None] = mapped_column(String(16), index=True)
    severity_score: Mapped[Decimal | None] = mapped_column(SCORE, index=True)
    severity_cvss_version: Mapped[str | None] = mapped_column(String(8))
    severity_vector: Mapped[str | None] = mapped_column(String(512))
    severity_assessor: Mapped[str | None] = mapped_column(String(255))
    severity_source: Mapped[str | None] = mapped_column(String(32))

    search_vector: Mapped[Any | None] = mapped_column(TSVECTOR)

    # Ingestion timestamps (this system's clock), distinct from the source timestamps above.
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class VulnerabilitySourceRecord(Base):
    """One source's record for a vulnerability, with the original payload."""

    __tablename__ = "vulnerability_source_records"
    __table_args__ = (
        UniqueConstraint("source", "source_record_id"),
        CheckConstraint("length(content_hash) = 64", name="content_hash_length"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str] = mapped_column(String(32))
    source_record_id: Mapped[str] = mapped_column(String(128))
    source_url: Mapped[str | None] = mapped_column(String(2048))
    source_status: Mapped[str | None] = mapped_column(String(64))
    assigner: Mapped[str | None] = mapped_column(String(255))
    title: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None]
    last_modified_at: Mapped[datetime | None]
    is_rejected: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    content_hash: Mapped[str] = mapped_column(String(64))
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB)

    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_fetched_at: Mapped[datetime]
    last_changed_at: Mapped[datetime]


class _SourceRecordChild:
    """Columns shared by rows that belong to a source record, kept in source order."""

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source_record_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerability_source_records.id", ondelete="CASCADE"), index=True
    )
    position: Mapped[int] = mapped_column(Integer)


class VulnerabilityCvssMetric(_SourceRecordChild, Base):
    __tablename__ = "vulnerability_cvss_metrics"
    __table_args__ = (
        UniqueConstraint("source_record_id", "position"),
        CheckConstraint(f"cvss_version IN {CVSS_VERSION_VALUES}", name="cvss_version"),
        CheckConstraint("base_score BETWEEN 0 AND 10", name="base_score_range"),
        CheckConstraint(f"base_severity IN {SEVERITY_VALUES}", name="base_severity"),
        CheckConstraint(f"assessor_type IN {ASSESSOR_TYPE_VALUES}", name="assessor_type"),
        CheckConstraint("exploitability_score BETWEEN 0 AND 10", name="exploitability_score_range"),
        CheckConstraint("impact_score BETWEEN 0 AND 10", name="impact_score_range"),
    )

    cvss_version: Mapped[str] = mapped_column(String(8))
    vector_string: Mapped[str] = mapped_column(String(512))
    base_score: Mapped[Decimal] = mapped_column(SCORE)
    base_severity: Mapped[str | None] = mapped_column(String(16))
    assessor: Mapped[str | None] = mapped_column(String(255))
    assessor_type: Mapped[str | None] = mapped_column(String(16))
    exploitability_score: Mapped[Decimal | None] = mapped_column(SCORE)
    impact_score: Mapped[Decimal | None] = mapped_column(SCORE)


class VulnerabilityWeakness(_SourceRecordChild, Base):
    __tablename__ = "vulnerability_weaknesses"
    __table_args__ = (
        UniqueConstraint("source_record_id", "position"),
        CheckConstraint(
            "cwe_id ~ '^(CWE-[0-9]{1,6}|NVD-CWE-[A-Za-z]{1,32})$'", name="cwe_id_format"
        ),
        CheckConstraint(f"assessor_type IN {ASSESSOR_TYPE_VALUES}", name="assessor_type"),
    )

    cwe_id: Mapped[str] = mapped_column(String(48), index=True)
    assessor: Mapped[str | None] = mapped_column(String(255))
    assessor_type: Mapped[str | None] = mapped_column(String(16))


class VulnerabilityReference(_SourceRecordChild, Base):
    """An external reference. Stored for display only: never fetched by the application."""

    __tablename__ = "vulnerability_references"
    __table_args__ = (
        UniqueConstraint("source_record_id", "position"),
        CheckConstraint("url ~* '^https?://'", name="url_scheme"),
    )

    url: Mapped[str] = mapped_column(String(2048))
    assessor: Mapped[str | None] = mapped_column(String(255))
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(64)), server_default=text("'{}'"))


class VulnerabilityAffectedProduct(_SourceRecordChild, Base):
    __tablename__ = "vulnerability_affected_products"
    __table_args__ = (
        UniqueConstraint("source_record_id", "position"),
        CheckConstraint(
            f"configuration_operator IN {OPERATOR_VALUES}", name="configuration_operator"
        ),
        CheckConstraint(f"node_operator IN {OPERATOR_VALUES}", name="node_operator"),
        CheckConstraint("configuration_index >= 0 AND node_index >= 0", name="indexes"),
        Index("ix_vulnerability_affected_products_vendor_product", "vendor", "product"),
        Index("ix_vulnerability_affected_products_target_software", "target_software"),
    )

    configuration_index: Mapped[int] = mapped_column(Integer)
    configuration_operator: Mapped[str | None] = mapped_column(String(3))
    node_index: Mapped[int] = mapped_column(Integer)
    node_operator: Mapped[str | None] = mapped_column(String(3))
    node_negate: Mapped[bool]
    vulnerable: Mapped[bool]
    cpe: Mapped[str] = mapped_column(String(1024))
    match_criteria_id: Mapped[str | None] = mapped_column(String(64))
    part: Mapped[str | None] = mapped_column(String(1))
    vendor: Mapped[str | None] = mapped_column(String(255))
    product: Mapped[str | None] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(255))
    version_start_including: Mapped[str | None] = mapped_column(String(255))
    version_start_excluding: Mapped[str | None] = mapped_column(String(255))
    version_end_including: Mapped[str | None] = mapped_column(String(255))
    version_end_excluding: Mapped[str | None] = mapped_column(String(255))
    target_software: Mapped[str | None] = mapped_column(String(255))
