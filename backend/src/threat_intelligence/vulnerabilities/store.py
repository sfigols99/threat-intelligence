"""Idempotent persistence of source records and consolidation of canonical vulnerabilities.

Rules:

* A source record is identified by ``(source, source_record_id)``. Re-ingesting an
  identical payload (same content hash) changes nothing but ``last_fetched_at``.
* A payload older than the stored one (by source modification time) is ignored, so
  overlapping windows and resumed runs can never roll a record back.
* A changed payload replaces only that source's record and evidence rows; other
  sources' records, including their CVSS assessments, are untouched.
* The canonical row is recomputed from all of its source records after every change.

Functions flush but never commit; the caller owns the transaction boundary.
"""

import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import cast, delete, func, insert, select, update
from sqlalchemy.dialects.postgresql import REGCONFIG
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from threat_intelligence.vulnerabilities.domain import (
    AssessorType,
    AttributedMetric,
    CvssMetric,
    CvssVersion,
    Severity,
    SourceVulnerability,
    select_display_metric,
)
from threat_intelligence.vulnerabilities.models import (
    Vulnerability,
    VulnerabilityAffectedProduct,
    VulnerabilityCvssMetric,
    VulnerabilityReference,
    VulnerabilitySourceRecord,
    VulnerabilityWeakness,
)

# Lower is preferred when sources disagree on a consolidated field: NVD's description and
# status win over the CISA KEV projection, whose title fills the gap NVD leaves.
SOURCE_PRIORITY: Mapping[str, int] = {"nvd": 0, "cisa_kev": 1}
SEARCH_CONFIG = "english"
# Affected vendor/product names added to the search document, so that "apache http server"
# finds vulnerabilities whose CPE applicability names apache:http_server. Bounded to keep
# the document small for records that list hundreds of products.
MAX_SEARCH_PRODUCTS = 50

_CHILD_MODELS = (
    VulnerabilityCvssMetric,
    VulnerabilityWeakness,
    VulnerabilityReference,
    VulnerabilityAffectedProduct,
)


class UpsertOutcome(StrEnum):
    CREATED = "created"
    UPDATED = "updated"
    UNCHANGED = "unchanged"
    # The stored record is newer than the incoming one; nothing was written.
    STALE = "stale"


class CanonicalConflictError(Exception):
    """The record's canonical identity collides with a different vulnerability."""


def source_rank(source: str) -> tuple[int, str]:
    return SOURCE_PRIORITY.get(source, len(SOURCE_PRIORITY)), source


def upsert_source_vulnerability(
    db: Session, record: SourceVulnerability, fetched_at: datetime
) -> UpsertOutcome:
    vulnerability_id = _lock_or_create_vulnerability(db, record)
    existing = db.scalar(
        select(VulnerabilitySourceRecord)
        .where(
            VulnerabilitySourceRecord.source == record.source,
            VulnerabilitySourceRecord.source_record_id == record.source_record_id,
        )
        .with_for_update()
    )

    if existing is None:
        row = VulnerabilitySourceRecord(
            vulnerability_id=vulnerability_id,
            source=record.source,
            source_record_id=record.source_record_id,
            first_seen_at=fetched_at,
        )
        _apply(row, record, fetched_at)
        db.add(row)
        db.flush()
        _insert_evidence(db, row.id, record)
        refresh_vulnerability(db, vulnerability_id)
        return UpsertOutcome.CREATED

    if existing.content_hash == record.content_hash:
        existing.last_fetched_at = fetched_at
        db.flush()
        return UpsertOutcome.UNCHANGED

    if (
        record.last_modified_at is not None
        and existing.last_modified_at is not None
        and record.last_modified_at < existing.last_modified_at
    ):
        return UpsertOutcome.STALE

    previous_vulnerability_id = existing.vulnerability_id
    existing.vulnerability_id = vulnerability_id
    _apply(existing, record, fetched_at)
    for model in _CHILD_MODELS:
        db.execute(delete(model).where(model.source_record_id == existing.id))
    db.flush()
    _insert_evidence(db, existing.id, record)
    refresh_vulnerability(db, vulnerability_id)
    if previous_vulnerability_id != vulnerability_id:
        refresh_vulnerability(db, previous_vulnerability_id)
    return UpsertOutcome.UPDATED


def delete_source_record(db: Session, source: str, source_record_id: str) -> bool:
    """Remove one source's record and recompute (or remove) its canonical vulnerability."""
    row = db.scalar(
        select(VulnerabilitySourceRecord)
        .where(
            VulnerabilitySourceRecord.source == source,
            VulnerabilitySourceRecord.source_record_id == source_record_id,
        )
        .with_for_update()
    )
    if row is None:
        return False
    vulnerability_id = row.vulnerability_id
    _lock_vulnerability(db, vulnerability_id)
    db.delete(row)
    db.flush()
    refresh_vulnerability(db, vulnerability_id)
    return True


def _lock_vulnerability(db: Session, vulnerability_id: uuid.UUID) -> None:
    db.execute(
        select(Vulnerability.id).where(Vulnerability.id == vulnerability_id).with_for_update()
    )


def _lock_or_create_vulnerability(db: Session, record: SourceVulnerability) -> uuid.UUID:
    db.execute(
        pg_insert(Vulnerability)
        .values(id=uuid.uuid4(), canonical_id=record.canonical_id, cve_id=record.cve_id)
        .on_conflict_do_nothing()
    )
    vulnerability_id = db.scalar(
        select(Vulnerability.id)
        .where(Vulnerability.canonical_id == record.canonical_id)
        .with_for_update()
    )
    if vulnerability_id is None:
        raise CanonicalConflictError("identifier already belongs to another vulnerability")
    return vulnerability_id


def _apply(row: VulnerabilitySourceRecord, record: SourceVulnerability, at: datetime) -> None:
    row.source_url = record.source_url
    row.source_status = record.source_status
    row.assigner = record.assigner
    row.title = record.title
    row.description = record.description
    row.published_at = record.published_at
    row.last_modified_at = record.last_modified_at
    row.is_rejected = record.is_rejected
    row.content_hash = record.content_hash
    row.raw = dict(record.raw)
    row.last_fetched_at = at
    row.last_changed_at = at


def _insert_evidence(db: Session, source_record_id: uuid.UUID, record: SourceVulnerability) -> None:
    rows: Sequence[tuple[Any, list[dict[str, Any]]]] = (
        (
            VulnerabilityCvssMetric,
            [
                {
                    "cvss_version": metric.version.value,
                    "vector_string": metric.vector,
                    "base_score": metric.base_score,
                    "base_severity": metric.base_severity.value if metric.base_severity else None,
                    "assessor": metric.assessor,
                    "assessor_type": metric.assessor_type.value if metric.assessor_type else None,
                    "exploitability_score": metric.exploitability_score,
                    "impact_score": metric.impact_score,
                }
                for metric in record.cvss_metrics
            ],
        ),
        (
            VulnerabilityWeakness,
            [
                {
                    "cwe_id": weakness.cwe_id,
                    "assessor": weakness.assessor,
                    "assessor_type": weakness.assessor_type.value
                    if weakness.assessor_type
                    else None,
                }
                for weakness in record.weaknesses
            ],
        ),
        (
            VulnerabilityReference,
            [
                {"url": ref.url, "assessor": ref.assessor, "tags": list(ref.tags)}
                for ref in record.references
            ],
        ),
        (
            VulnerabilityAffectedProduct,
            [
                {
                    "configuration_index": product.configuration_index,
                    "configuration_operator": product.configuration_operator,
                    "node_index": product.node_index,
                    "node_operator": product.node_operator,
                    "node_negate": product.node_negate,
                    "vulnerable": product.vulnerable,
                    "cpe": product.cpe,
                    "match_criteria_id": product.match_criteria_id,
                    "part": product.part,
                    "vendor": product.vendor,
                    "product": product.product,
                    "version": product.version,
                    "version_start_including": product.version_start_including,
                    "version_start_excluding": product.version_start_excluding,
                    "version_end_including": product.version_end_including,
                    "version_end_excluding": product.version_end_excluding,
                    "target_software": product.target_software,
                }
                for product in record.affected_products
            ],
        ),
    )
    for model, values in rows:
        if values:
            db.execute(
                insert(model),
                [
                    {"id": uuid.uuid4(), "source_record_id": source_record_id, "position": i, **v}
                    for i, v in enumerate(values)
                ],
            )


def refresh_vulnerability(db: Session, vulnerability_id: uuid.UUID) -> None:
    """Recompute the canonical row's consolidated fields from all of its source records."""
    records = sorted(
        db.scalars(
            select(VulnerabilitySourceRecord).where(
                VulnerabilitySourceRecord.vulnerability_id == vulnerability_id
            )
        ),
        key=lambda row: source_rank(row.source),
    )
    if not records:
        db.execute(delete(Vulnerability).where(Vulnerability.id == vulnerability_id))
        return

    vulnerability = db.get_one(Vulnerability, vulnerability_id)
    title = _first(row.title for row in records)
    description = _first(row.description for row in records)
    published = [row.published_at for row in records if row.published_at is not None]
    modified = [row.last_modified_at for row in records if row.last_modified_at is not None]
    display = select_display_metric(_attributed_metrics(db, vulnerability_id), SOURCE_PRIORITY)
    document = " ".join(
        part
        for part in (
            vulnerability.canonical_id,
            vulnerability.cve_id,
            title,
            description,
            _product_search_terms(db, vulnerability_id),
        )
        if part
    )
    db.execute(
        update(Vulnerability)
        .where(Vulnerability.id == vulnerability_id)
        .values(
            title=title,
            description=description,
            # Earliest known publication and latest known modification across sources.
            published_at=min(published, default=None),
            last_modified_at=max(modified, default=None),
            # The preferred source's status decides whether the identifier was rejected.
            is_rejected=records[0].is_rejected,
            severity=display.metric.effective_severity().value if display else None,
            severity_score=display.metric.base_score if display else None,
            severity_cvss_version=display.metric.version.value if display else None,
            severity_vector=display.metric.vector if display else None,
            severity_assessor=display.metric.assessor if display else None,
            severity_source=display.source if display else None,
            search_vector=func.to_tsvector(cast(SEARCH_CONFIG, REGCONFIG), document),
            updated_at=func.now(),
        )
        .execution_options(synchronize_session=False)
    )
    db.expire(vulnerability)


def _product_search_terms(db: Session, vulnerability_id: uuid.UUID) -> str | None:
    """Affected vendor and product names, with CPE underscores read as spaces.

    Ordered and limited by the database, exactly like the backfill in migration 0003.
    """
    pairs = (
        select(VulnerabilityAffectedProduct.vendor, VulnerabilityAffectedProduct.product)
        .join(
            VulnerabilitySourceRecord,
            VulnerabilitySourceRecord.id == VulnerabilityAffectedProduct.source_record_id,
        )
        .where(
            VulnerabilitySourceRecord.vulnerability_id == vulnerability_id,
            VulnerabilityAffectedProduct.vulnerable.is_(True),
            VulnerabilityAffectedProduct.node_negate.is_(False),
            VulnerabilityAffectedProduct.vendor.is_not(None),
            VulnerabilityAffectedProduct.product.is_not(None),
        )
        .distinct()
        .order_by(VulnerabilityAffectedProduct.vendor, VulnerabilityAffectedProduct.product)
        .limit(MAX_SEARCH_PRODUCTS)
    )
    terms = [
        f"{vendor.replace('_', ' ')} {product.replace('_', ' ')}"
        for vendor, product in db.execute(pairs)
        if vendor is not None and product is not None
    ]
    return " ".join(terms) or None


def _first(values: Any) -> Any:
    return next((value for value in values if value is not None), None)


def _attributed_metrics(db: Session, vulnerability_id: uuid.UUID) -> list[AttributedMetric]:
    rows = db.execute(
        select(VulnerabilityCvssMetric, VulnerabilitySourceRecord.source)
        .join(
            VulnerabilitySourceRecord,
            VulnerabilitySourceRecord.id == VulnerabilityCvssMetric.source_record_id,
        )
        .where(VulnerabilitySourceRecord.vulnerability_id == vulnerability_id)
    ).all()
    return [AttributedMetric(source=source, metric=metric_from_row(row)) for row, source in rows]


def metric_from_row(row: VulnerabilityCvssMetric) -> CvssMetric:
    return CvssMetric(
        version=CvssVersion(row.cvss_version),
        vector=row.vector_string,
        base_score=row.base_score,
        base_severity=Severity(row.base_severity) if row.base_severity else None,
        assessor=row.assessor,
        assessor_type=AssessorType(row.assessor_type) if row.assessor_type else None,
        exploitability_score=row.exploitability_score,
        impact_score=row.impact_score,
    )
