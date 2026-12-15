"""Read queries for the vulnerability catalog. All user input reaches SQL as bound parameters."""

import re
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from sqlalchemy import ColumnElement, Select, cast, exists, func, or_, select
from sqlalchemy.dialects.postgresql import REGCONFIG
from sqlalchemy.orm import Session

from threat_intelligence.exploitation.models import EpssScore, KevEntry
from threat_intelligence.exploitation.queries import (
    active_kev_ids,
    epss_scores_for,
    kev_entries_for,
)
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
    # Exploitation context; records without the value sort last in both directions.
    EPSS_DESC = "-epss"
    EPSS_ASC = "epss"
    KEV_ADDED_DESC = "-kev_added"


_ORDERING: dict[VulnerabilitySort, tuple[ColumnElement[Any], ...]] = {
    VulnerabilitySort.PUBLISHED_DESC: (Vulnerability.published_at.desc().nulls_last(),),
    VulnerabilitySort.PUBLISHED_ASC: (Vulnerability.published_at.asc().nulls_last(),),
    VulnerabilitySort.MODIFIED_DESC: (Vulnerability.last_modified_at.desc().nulls_last(),),
    VulnerabilitySort.MODIFIED_ASC: (Vulnerability.last_modified_at.asc().nulls_last(),),
    VulnerabilitySort.SEVERITY_DESC: (Vulnerability.severity_score.desc().nulls_last(),),
    VulnerabilitySort.SEVERITY_ASC: (Vulnerability.severity_score.asc().nulls_last(),),
    VulnerabilitySort.ID_ASC: (),
    VulnerabilitySort.ID_DESC: (Vulnerability.canonical_id.desc(),),
    VulnerabilitySort.EPSS_DESC: (EpssScore.probability.desc().nulls_last(),),
    VulnerabilitySort.EPSS_ASC: (EpssScore.probability.asc().nulls_last(),),
    VulnerabilitySort.KEV_ADDED_DESC: (KevEntry.date_added.desc().nulls_last(),),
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
    # Range of the representative CVSS base score; vulnerabilities without a score are
    # excluded when either bound is set (an unknown score is not inside any range).
    cvss_min: Decimal | None = None
    cvss_max: Decimal | None = None
    # Exact CPE vendor and/or product names (lowercase), matched against vulnerable
    # applicability entries only.
    vendor: str | None = None
    product: str | None = None
    # True: listed in the CISA KEV catalog; False: not listed (which is not evidence that
    # a vulnerability is not exploited).
    kev: bool | None = None
    # EPSS probability range; vulnerabilities without a score are excluded when set.
    epss_min: Decimal | None = None
    epss_max: Decimal | None = None
    # Restricts results to a precomputed condition (the caller's watchlist).
    watchlist_condition: ColumnElement[bool] | None = None


@dataclass(frozen=True, slots=True)
class ProductRef:
    vendor: str
    product: str


@dataclass(frozen=True, slots=True)
class ProductPreview:
    """A few affected vendor/product pairs for list views, with the distinct total."""

    items: list[ProductRef]
    total: int


@dataclass(frozen=True, slots=True)
class VulnerabilityListing:
    items: list[Vulnerability]
    total: int
    sources: dict[uuid.UUID, list[str]]
    products: dict[uuid.UUID, ProductPreview] = field(default_factory=dict)
    kev: dict[str, KevEntry] = field(default_factory=dict)
    epss: dict[str, EpssScore] = field(default_factory=dict)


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
    # Includes an entry removed from the catalog, so its history stays visible.
    kev: KevEntry | None = None
    epss: EpssScore | None = None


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
    if filters.cvss_min is not None:
        statement = statement.where(Vulnerability.severity_score >= filters.cvss_min)
    if filters.cvss_max is not None:
        statement = statement.where(Vulnerability.severity_score <= filters.cvss_max)
    if filters.vendor or filters.product:
        statement = statement.where(_affects_product(filters.vendor, filters.product))
    if filters.kev is True:
        statement = statement.where(Vulnerability.cve_id.in_(active_kev_ids()))
    elif filters.kev is False:
        statement = statement.where(
            or_(Vulnerability.cve_id.is_(None), Vulnerability.cve_id.not_in(active_kev_ids()))
        )
    if filters.epss_min is not None or filters.epss_max is not None:
        scored = select(EpssScore.cve_id)
        if filters.epss_min is not None:
            scored = scored.where(EpssScore.probability >= filters.epss_min)
        if filters.epss_max is not None:
            scored = scored.where(EpssScore.probability <= filters.epss_max)
        statement = statement.where(Vulnerability.cve_id.in_(scored))
    if filters.watchlist_condition is not None:
        statement = statement.where(filters.watchlist_condition)
    return statement


def _join_for_sort(statement: Select[Any], sort: VulnerabilitySort) -> Select[Any]:
    if sort in {VulnerabilitySort.EPSS_DESC, VulnerabilitySort.EPSS_ASC}:
        return statement.outerjoin(EpssScore, EpssScore.cve_id == Vulnerability.cve_id)
    if sort == VulnerabilitySort.KEV_ADDED_DESC:
        return statement.outerjoin(
            KevEntry,
            (KevEntry.cve_id == Vulnerability.cve_id) & KevEntry.removed_at.is_(None),
        )
    return statement


def vulnerable_products() -> Select[Any]:
    """Applicability entries that state a product is vulnerable, joined to their vulnerability.

    Entries with ``vulnerable = false`` describe the platform a product runs on, and negated
    nodes describe exclusions; neither means the named product is affected.
    """
    return (
        select(VulnerabilitySourceRecord.vulnerability_id)
        .select_from(VulnerabilityAffectedProduct)
        .join(
            VulnerabilitySourceRecord,
            VulnerabilitySourceRecord.id == VulnerabilityAffectedProduct.source_record_id,
        )
        .where(
            VulnerabilityAffectedProduct.vulnerable.is_(True),
            VulnerabilityAffectedProduct.node_negate.is_(False),
        )
    )


def _affects_product(vendor: str | None, product: str | None) -> ColumnElement[bool]:
    matches = vulnerable_products()
    if vendor:
        matches = matches.where(VulnerabilityAffectedProduct.vendor == vendor)
    if product:
        matches = matches.where(VulnerabilityAffectedProduct.product == product)
    return Vulnerability.id.in_(matches)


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
        db.scalars(
            _join_for_sort(filtered, sort)
            .order_by(*_ORDERING[sort], tie_breaker)
            .offset(offset)
            .limit(limit)
        )
    )
    cve_ids = [item.cve_id for item in items if item.cve_id]
    return VulnerabilityListing(
        items=items,
        total=total,
        sources=_sources_for(db, items),
        products=product_previews(db, [item.id for item in items]),
        kev=kev_entries_for(db, cve_ids),
        epss=epss_scores_for(db, cve_ids),
    )


PRODUCT_PREVIEW_SIZE = 3


def product_previews(
    db: Session, vulnerability_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, ProductPreview]:
    """Up to three affected vendor/product pairs per vulnerability, in one query."""
    if not vulnerability_ids:
        return {}
    pairs = (
        vulnerable_products()
        .add_columns(VulnerabilityAffectedProduct.vendor, VulnerabilityAffectedProduct.product)
        .where(
            VulnerabilitySourceRecord.vulnerability_id.in_(vulnerability_ids),
            VulnerabilityAffectedProduct.vendor.is_not(None),
            VulnerabilityAffectedProduct.product.is_not(None),
        )
        .distinct()
        .subquery()
    )
    ranked = select(
        pairs.c.vulnerability_id,
        pairs.c.vendor,
        pairs.c.product,
        func.row_number()
        .over(partition_by=pairs.c.vulnerability_id, order_by=(pairs.c.vendor, pairs.c.product))
        .label("rank"),
        func.count().over(partition_by=pairs.c.vulnerability_id).label("total"),
    ).subquery()
    rows = db.execute(
        select(ranked.c.vulnerability_id, ranked.c.vendor, ranked.c.product, ranked.c.total)
        .where(ranked.c.rank <= PRODUCT_PREVIEW_SIZE)
        .order_by(ranked.c.vulnerability_id, ranked.c.rank)
    ).all()
    result: dict[uuid.UUID, ProductPreview] = {}
    for vulnerability_id, vendor, product, total in rows:
        preview = result.setdefault(vulnerability_id, ProductPreview(items=[], total=total))
        preview.items.append(ProductRef(vendor=vendor, product=product))
    return result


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
        kev=kev_entries_for(db, [vulnerability.cve_id], include_removed=True).get(
            vulnerability.cve_id
        )
        if vulnerability.cve_id
        else None,
        epss=epss_scores_for(db, [vulnerability.cve_id]).get(vulnerability.cve_id)
        if vulnerability.cve_id
        else None,
    )
