"""Technology identifiers known to the catalog, and match statistics for watchlist entries.

Suggestions come from CPE names that sources state as vulnerable, so every suggestion can
actually match. Counts are distinct, non-rejected vulnerabilities.
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import ColumnElement, Select, distinct, func, select, tuple_
from sqlalchemy.orm import Session

from threat_intelligence.vulnerabilities.models import (
    Vulnerability,
    VulnerabilityAffectedProduct,
    VulnerabilitySourceRecord,
)
from threat_intelligence.watchlists.matching import keyword_query
from threat_intelligence.watchlists.models import WatchKind, WatchlistEntry

AP = VulnerabilityAffectedProduct


@dataclass(frozen=True, slots=True)
class Technology:
    kind: WatchKind
    vendor: str | None
    product: str | None
    ecosystem: str | None
    vulnerability_count: int


@dataclass(frozen=True, slots=True)
class EntryStatistics:
    total: int
    recent: int


def like_pattern(term: str) -> str:
    """A case-insensitive substring pattern. LIKE wildcards in the input match literally;
    spaces match the underscores that CPE names use between words."""
    escaped = term.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped.replace(' ', chr(92) + '_')}%"


def _vulnerable_rows(*columns: Any) -> Select[Any]:
    return (
        select(*columns)
        .select_from(AP)
        .join(VulnerabilitySourceRecord, VulnerabilitySourceRecord.id == AP.source_record_id)
        .join(Vulnerability, Vulnerability.id == VulnerabilitySourceRecord.vulnerability_id)
        .where(
            AP.vulnerable.is_(True),
            AP.node_negate.is_(False),
            Vulnerability.is_rejected.is_(False),
        )
    )


def search_technologies(db: Session, term: str, kind: WatchKind, limit: int) -> list[Technology]:
    pattern = like_pattern(term)
    count = func.count(distinct(VulnerabilitySourceRecord.vulnerability_id)).label("count")
    if kind == WatchKind.VENDOR:
        statement = (
            _vulnerable_rows(AP.vendor, count)
            .where(AP.vendor.ilike(pattern, escape="\\"))
            .group_by(AP.vendor)
            .order_by(count.desc(), AP.vendor)
        )
        return [
            Technology(kind, vendor, None, None, n)
            for vendor, n in db.execute(statement.limit(limit))
        ]
    if kind == WatchKind.PRODUCT:
        statement = (
            _vulnerable_rows(AP.vendor, AP.product, count)
            .where(
                AP.vendor.is_not(None),
                AP.product.ilike(pattern, escape="\\") | AP.vendor.ilike(pattern, escape="\\"),
            )
            .group_by(AP.vendor, AP.product)
            .order_by(count.desc(), AP.vendor, AP.product)
        )
        return [
            Technology(kind, vendor, product, None, n)
            for vendor, product, n in db.execute(statement.limit(limit))
        ]
    if kind == WatchKind.ECOSYSTEM:
        statement = (
            _vulnerable_rows(AP.target_software, count)
            .where(AP.target_software.ilike(pattern, escape="\\"))
            .group_by(AP.target_software)
            .order_by(count.desc(), AP.target_software)
        )
        return [
            Technology(kind, None, None, ecosystem, n)
            for ecosystem, n in db.execute(statement.limit(limit))
        ]
    raise ValueError("keywords are free text, not catalog identifiers")


def entry_statistics(
    db: Session, entries: Sequence[WatchlistEntry], since: datetime
) -> dict[uuid.UUID, EntryStatistics]:
    """Matching vulnerabilities per entry: all, and those published since ``since``.

    One grouped query per identifier kind, plus one query per keyword entry (text search
    cannot be grouped). The number of entries per user is bounded.
    """
    result: dict[uuid.UUID, EntryStatistics] = {}
    vulnerability = VulnerabilitySourceRecord.vulnerability_id
    total = func.count(distinct(vulnerability))
    recent = func.count(distinct(vulnerability)).filter(Vulnerability.published_at >= since)

    def grouped(
        kind: WatchKind,
        columns: Sequence[Any],
        condition: ColumnElement[bool],
        key: Any,
    ) -> None:
        selected = [entry for entry in entries if entry.kind == kind.value]
        if not selected:
            return
        rows = db.execute(
            _vulnerable_rows(*columns, total, recent).where(condition).group_by(*columns)
        ).all()
        counts = {tuple(row[: len(columns)]): (row[-2], row[-1]) for row in rows}
        for entry in selected:
            n_total, n_recent = counts.get(key(entry), (0, 0))
            result[entry.id] = EntryStatistics(total=n_total, recent=n_recent)

    vendors = [e.vendor for e in entries if e.kind == WatchKind.VENDOR.value]
    grouped(WatchKind.VENDOR, [AP.vendor], AP.vendor.in_(vendors), lambda e: (e.vendor,))
    products = [(e.vendor, e.product) for e in entries if e.kind == WatchKind.PRODUCT.value]
    grouped(
        WatchKind.PRODUCT,
        [AP.vendor, AP.product],
        tuple_(AP.vendor, AP.product).in_(products),
        lambda e: (e.vendor, e.product),
    )
    ecosystems = [e.ecosystem for e in entries if e.kind == WatchKind.ECOSYSTEM.value]
    grouped(
        WatchKind.ECOSYSTEM,
        [AP.target_software],
        AP.target_software.in_(ecosystems),
        lambda e: (e.ecosystem,),
    )
    for entry in entries:
        if entry.kind != WatchKind.KEYWORD.value or not entry.keyword:
            continue
        matches = Vulnerability.search_vector.op("@@")(keyword_query(entry.keyword))
        row = db.execute(
            select(
                func.count(),
                func.count().filter(Vulnerability.published_at >= since),
            ).where(matches, Vulnerability.is_rejected.is_(False))
        ).one()
        result[entry.id] = EntryStatistics(total=row[0], recent=row[1])
    return result
