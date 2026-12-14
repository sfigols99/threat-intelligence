"""Read queries for the vulnerability catalog. All user input reaches SQL as bound parameters."""

import re
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import ColumnElement, Select, cast, exists, func, or_, select
from sqlalchemy.dialects.postgresql import REGCONFIG
from sqlalchemy.orm import Session

from threat_intelligence.vulnerabilities.models import (
    Vulnerability,
    VulnerabilityAffectedProduct,
    VulnerabilityCvssMetric,
    VulnerabilityReference,
    VulnerabilitySourceRecord,
    VulnerabilityWeakness,
)
from threat_intelligence.vulnerabilities.store import SEARCH_CONFIG, source_rank

CVE_QUERY_PATTERN = re.compile(r"^CVE-\d{4}(-\d{0,19})?$", re.IGNORECASE)
FULL_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.IGNORECASE)
UNKNOWN_SEVERITY = "unknown"
MAX_AFFECTED_PRODUCTS_IN_DETAIL = 1000


class VulnerabilitySort(StrEnum):
    PUBLISHED_DESC = "-published_at"
    PUBLISHED_ASC = "published_at"
    MODIFIED_DESC = "-last_modified_at"
    MODIFIED_ASC = "last_modified_at"
    SEVERITY_DESC = "-severity"
    SEVERITY_ASC = "severity"
    ID_ASC = "canonical_id"
    ID_DESC = "-canonical_id"


_ORDERING: dict[VulnerabilitySort, tuple[ColumnElement[Any], ...]] = {
    VulnerabilitySort.PUBLISHED_DESC: (Vulnerability.published_at.desc().nulls_last(),),
    VulnerabilitySort.PUBLISHED_ASC: (Vulnerability.published_at.asc().nulls_last(),),
    VulnerabilitySort.MODIFIED_DESC: (Vulnerability.last_modified_at.desc().nulls_last(),),
    VulnerabilitySort.MODIFIED_ASC: (Vulnerability.last_modified_at.asc().nulls_last(),),
    VulnerabilitySort.SEVERITY_DESC: (Vulnerability.severity_score.desc().nulls_last(),),
    VulnerabilitySort.SEVERITY_ASC: (Vulnerability.severity_score.asc().nulls_last(),),
    VulnerabilitySort.ID_ASC: (),
    VulnerabilitySort.ID_DESC: (Vulnerability.canonical_id.desc(),),
}


@dataclass(frozen=True, slots=True)
class VulnerabilityFilters:
    text: str | None = None
    # Severity ratings, plus "unknown" for vulnerabilities without any CVSS score.
    severities: frozenset[str] = frozenset()
    source: str | None = None
    published_from: datetime | None = None
    published_to: datetime | None = None
    modified_from: datetime | None = None
    modified_to: datetime | None = None
    include_rejected: bool = False


@dataclass(frozen=True, slots=True)
class VulnerabilityListing:
    items: list[Vulnerability]
    total: int
    sources: dict[uuid.UUID, list[str]]


@dataclass(frozen=True, slots=True)
class VulnerabilityDetail:
    vulnerability: Vulnerability
    source_records: list[VulnerabilitySourceRecord]
    cvss_metrics: list[VulnerabilityCvssMetric]
    weaknesses: list[VulnerabilityWeakness]
    references: list[VulnerabilityReference]
    affected_products: list[VulnerabilityAffectedProduct]
    affected_products_total: int
    record_sources: dict[uuid.UUID, str] = field(default_factory=dict)


def _apply_filters(statement: Select[Any], filters: VulnerabilityFilters) -> Select[Any]:
    if filters.text:
        text = filters.text.strip()
        if FULL_CVE_PATTERN.fullmatch(text):
            statement = statement.where(Vulnerability.cve_id == text.upper())
        elif CVE_QUERY_PATTERN.fullmatch(text):
            # Prefix of a CVE identifier: only digits and dashes, so no LIKE wildcards.
            statement = statement.where(Vulnerability.cve_id.startswith(text.upper()))
        else:
            query = func.websearch_to_tsquery(cast(SEARCH_CONFIG, REGCONFIG), text)
            statement = statement.where(Vulnerability.search_vector.op("@@")(query))
    if filters.severities:
        ratings = sorted(filters.severities - {UNKNOWN_SEVERITY})
        conditions: list[ColumnElement[bool]] = []
        if ratings:
            conditions.append(Vulnerability.severity.in_(ratings))
        if UNKNOWN_SEVERITY in filters.severities:
            conditions.append(Vulnerability.severity.is_(None))
        statement = statement.where(or_(*conditions))
    if filters.source:
        statement = statement.where(
            exists().where(
                VulnerabilitySourceRecord.vulnerability_id == Vulnerability.id,
                VulnerabilitySourceRecord.source == filters.source,
            )
        )
    if filters.published_from:
        statement = statement.where(Vulnerability.published_at >= filters.published_from)
    if filters.published_to:
        statement = statement.where(Vulnerability.published_at <= filters.published_to)
    if filters.modified_from:
        statement = statement.where(Vulnerability.last_modified_at >= filters.modified_from)
    if filters.modified_to:
        statement = statement.where(Vulnerability.last_modified_at <= filters.modified_to)
    if not filters.include_rejected:
        statement = statement.where(Vulnerability.is_rejected.is_(False))
    return statement


def list_vulnerabilities(
    db: Session,
    filters: VulnerabilityFilters,
    sort: VulnerabilitySort,
    offset: int,
    limit: int,
) -> VulnerabilityListing:
    filtered = _apply_filters(select(Vulnerability), filters)
    total = db.scalar(select(func.count()).select_from(filtered.order_by(None).subquery())) or 0
    # canonical_id is unique, so it makes every ordering total and deterministic.
    tie_breaker = (
        Vulnerability.canonical_id.desc()
        if sort == VulnerabilitySort.ID_DESC
        else Vulnerability.canonical_id.asc()
    )
    items = list(
        db.scalars(filtered.order_by(*_ORDERING[sort], tie_breaker).offset(offset).limit(limit))
    )
    return VulnerabilityListing(items=items, total=total, sources=_sources_for(db, items))


def _sources_for(
    db: Session, vulnerabilities: Sequence[Vulnerability]
) -> dict[uuid.UUID, list[str]]:
    result: dict[uuid.UUID, list[str]] = defaultdict(list)
    if not vulnerabilities:
        return result
    rows = db.execute(
        select(VulnerabilitySourceRecord.vulnerability_id, VulnerabilitySourceRecord.source)
        .where(VulnerabilitySourceRecord.vulnerability_id.in_([v.id for v in vulnerabilities]))
        .distinct()
    ).all()
    for vulnerability_id, source in rows:
        result[vulnerability_id].append(source)
    for sources in result.values():
        sources.sort(key=source_rank)
    return result


def get_vulnerability_detail(db: Session, identifier: str) -> VulnerabilityDetail | None:
    """Look up by canonical identifier or CVE identifier (case-insensitive)."""
    normalized = identifier.strip().upper()
    vulnerability = db.scalar(
        select(Vulnerability).where(
            or_(Vulnerability.canonical_id == normalized, Vulnerability.cve_id == normalized)
        )
    )
    if vulnerability is None:
        return None
    records = sorted(
        db.scalars(
            select(VulnerabilitySourceRecord).where(
                VulnerabilitySourceRecord.vulnerability_id == vulnerability.id
            )
        ),
        key=lambda row: source_rank(row.source),
    )
    record_ids = [record.id for record in records]

    def children[
        T: (
            VulnerabilityCvssMetric,
            VulnerabilityWeakness,
            VulnerabilityReference,
            VulnerabilityAffectedProduct,
        )
    ](model: type[T], limit: int | None = None) -> list[T]:
        # Preferred source first, then source order; a limit keeps the preferred rows.
        rows: list[T] = []
        for record_id in record_ids:
            remaining = None if limit is None else limit - len(rows)
            if remaining == 0:
                break
            rows.extend(
                db.scalars(
                    select(model)
                    .where(model.source_record_id == record_id)
                    .order_by(model.position)
                    .limit(remaining)
                )
            )
        return rows

    affected_total = db.scalar(
        select(func.count())
        .select_from(VulnerabilityAffectedProduct)
        .where(VulnerabilityAffectedProduct.source_record_id.in_(record_ids))
    )
    return VulnerabilityDetail(
        vulnerability=vulnerability,
        source_records=records,
        cvss_metrics=children(VulnerabilityCvssMetric),
        weaknesses=children(VulnerabilityWeakness),
        references=children(VulnerabilityReference),
        affected_products=children(VulnerabilityAffectedProduct, MAX_AFFECTED_PRODUCTS_IN_DETAIL),
        affected_products_total=affected_total or 0,
        record_sources={record.id: record.source for record in records},
    )
