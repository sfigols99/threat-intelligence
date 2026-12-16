"""Deterministic matching of watchlist entries against the vulnerability catalog.

Two kinds of match, always reported with their evidence and never as confirmed exposure:

* ``identifier``: a CPE vendor, vendor/product or target-software name of the entry equals
  the corresponding component of an applicability entry that the source states is
  vulnerable (non-negated). It means the source lists the technology as affected; whether
  a particular installation is affected depends on its version, which belongs to asset
  inventory (a later phase).
* ``text``: a keyword appears in the vulnerability's searchable text (identifier, title,
  description, affected product names). A potential match only.

Entries are passed in by the caller, who loads them for the current owner only.
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import ColumnElement, any_, cast, exists, false, func, or_, select, tuple_
from sqlalchemy.dialects.postgresql import REGCONFIG
from sqlalchemy.orm import Session

from threat_intelligence.intelligence.models import IntelligenceItem
from threat_intelligence.vulnerabilities.models import (
    Vulnerability,
    VulnerabilityAffectedProduct,
    VulnerabilitySourceRecord,
)
from threat_intelligence.vulnerabilities.queries import vulnerable_products
from threat_intelligence.vulnerabilities.store import SEARCH_CONFIG
from threat_intelligence.watchlists.models import WatchKind, WatchlistEntry

MatchType = Literal["identifier", "text"]


@dataclass(frozen=True, slots=True)
class MatchEvidence:
    entry_id: uuid.UUID
    kind: WatchKind
    match_type: MatchType
    # The CPE string that matched, or the keyword that matched the text.
    evidence: str


def _of_kind(entries: Sequence[WatchlistEntry], kind: WatchKind) -> list[WatchlistEntry]:
    return [entry for entry in entries if entry.kind == kind.value]


def keyword_query(keyword: str) -> Any:
    return func.websearch_to_tsquery(cast(SEARCH_CONFIG, REGCONFIG), keyword)


def affected_product_condition(entries: Sequence[WatchlistEntry]) -> ColumnElement[bool] | None:
    """Condition on VulnerabilityAffectedProduct rows matching any identifier entry."""
    vendors = [e.vendor for e in _of_kind(entries, WatchKind.VENDOR) if e.vendor]
    products = [
        (e.vendor, e.product)
        for e in _of_kind(entries, WatchKind.PRODUCT)
        if e.vendor and e.product
    ]
    ecosystems = [e.ecosystem for e in _of_kind(entries, WatchKind.ECOSYSTEM) if e.ecosystem]
    conditions: list[ColumnElement[bool]] = []
    if vendors:
        conditions.append(VulnerabilityAffectedProduct.vendor.in_(vendors))
    if products:
        conditions.append(
            tuple_(VulnerabilityAffectedProduct.vendor, VulnerabilityAffectedProduct.product).in_(
                products
            )
        )
    if ecosystems:
        conditions.append(VulnerabilityAffectedProduct.target_software.in_(ecosystems))
    return or_(*conditions) if conditions else None


def vulnerability_condition(entries: Sequence[WatchlistEntry]) -> ColumnElement[bool]:
    """Vulnerabilities matching any entry (identifier or text). False for an empty list."""
    parts: list[ColumnElement[bool]] = []
    products = affected_product_condition(entries)
    if products is not None:
        parts.append(Vulnerability.id.in_(vulnerable_products().where(products)))
    for entry in _of_kind(entries, WatchKind.KEYWORD):
        if entry.keyword:
            parts.append(Vulnerability.search_vector.op("@@")(keyword_query(entry.keyword)))
    return or_(*parts) if parts else false()


def matched_vulnerability_ids(
    db: Session, entries: Sequence[WatchlistEntry], vulnerability_ids: Sequence[uuid.UUID]
) -> set[uuid.UUID]:
    """Which of the given vulnerabilities match the watchlist, in one query."""
    if not entries or not vulnerability_ids:
        return set()
    return set(
        db.scalars(
            select(Vulnerability.id).where(
                Vulnerability.id.in_(vulnerability_ids), vulnerability_condition(entries)
            )
        )
    )


def vulnerability_matches(
    db: Session, entries: Sequence[WatchlistEntry], vulnerability_id: uuid.UUID
) -> list[MatchEvidence]:
    """Every entry matching one vulnerability, with the evidence for each match."""
    if not entries:
        return []
    matches: list[MatchEvidence] = []
    identifier_entries = [e for e in entries if e.kind != WatchKind.KEYWORD.value]
    if identifier_entries:
        rows = db.execute(
            select(
                VulnerabilityAffectedProduct.vendor,
                VulnerabilityAffectedProduct.product,
                VulnerabilityAffectedProduct.target_software,
                VulnerabilityAffectedProduct.cpe,
            )
            .join(
                VulnerabilitySourceRecord,
                VulnerabilitySourceRecord.id == VulnerabilityAffectedProduct.source_record_id,
            )
            .where(
                VulnerabilitySourceRecord.vulnerability_id == vulnerability_id,
                VulnerabilityAffectedProduct.vulnerable.is_(True),
                VulnerabilityAffectedProduct.node_negate.is_(False),
            )
            .order_by(VulnerabilityAffectedProduct.position)
        ).all()
        for entry in identifier_entries:
            for vendor, product, target_software, cpe in rows:
                if _identifier_match(entry, vendor, product, target_software):
                    matches.append(
                        MatchEvidence(entry.id, WatchKind(entry.kind), "identifier", cpe)
                    )
                    break
    keyword_entries = [e for e in entries if e.kind == WatchKind.KEYWORD.value and e.keyword]
    if keyword_entries:
        flags = db.execute(
            select(
                *(
                    Vulnerability.search_vector.op("@@")(keyword_query(entry.keyword or ""))
                    for entry in keyword_entries
                )
            ).where(Vulnerability.id == vulnerability_id)
        ).one_or_none()
        for entry, matched in zip(keyword_entries, flags or (), strict=False):
            if matched:
                matches.append(
                    MatchEvidence(entry.id, WatchKind.KEYWORD, "text", entry.keyword or "")
                )
    return matches


def _identifier_match(
    entry: WatchlistEntry, vendor: str | None, product: str | None, target_software: str | None
) -> bool:
    if entry.kind == WatchKind.VENDOR.value:
        return vendor is not None and vendor == entry.vendor
    if entry.kind == WatchKind.PRODUCT.value:
        return vendor == entry.vendor and product is not None and product == entry.product
    if entry.kind == WatchKind.ECOSYSTEM.value:
        return target_software is not None and target_software == entry.ecosystem
    return False


# --- Intelligence feed items -------------------------------------------------------------


def _name_phrase(value: str) -> Any:
    """A CPE name as a phrase query: "http_server" matches the words "http server"."""
    return func.phraseto_tsquery(cast(SEARCH_CONFIG, REGCONFIG), value.replace("_", " "))


def feed_identifier_condition(entries: Sequence[WatchlistEntry]) -> ColumnElement[bool]:
    """Items that mention a CVE whose applicability lists a followed technology."""
    products = affected_product_condition(entries)
    if products is None:
        return false()
    return exists(
        select(Vulnerability.id).where(
            Vulnerability.cve_id == any_(IntelligenceItem.cve_ids),
            Vulnerability.id.in_(vulnerable_products().where(products)),
        )
    )


def feed_text_condition(entries: Sequence[WatchlistEntry]) -> ColumnElement[bool]:
    """Items whose title or excerpt mentions a followed name or keyword (potential)."""
    parts: list[ColumnElement[bool]] = []
    for entry in entries:
        name = {
            WatchKind.VENDOR.value: entry.vendor,
            WatchKind.PRODUCT.value: entry.product,
            WatchKind.ECOSYSTEM.value: entry.ecosystem,
        }.get(entry.kind)
        if name:
            parts.append(IntelligenceItem.search_vector.op("@@")(_name_phrase(name)))
        elif entry.kind == WatchKind.KEYWORD.value and entry.keyword:
            parts.append(IntelligenceItem.search_vector.op("@@")(keyword_query(entry.keyword)))
    return or_(*parts) if parts else false()


def feed_condition(entries: Sequence[WatchlistEntry]) -> ColumnElement[bool]:
    if not entries:
        return false()
    return or_(feed_identifier_condition(entries), feed_text_condition(entries))
