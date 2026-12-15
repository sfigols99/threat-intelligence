"""Vulnerability catalog: listing, search, filtering and detail. Requires a signed-in user.

Public intelligence is shared by all users; nothing here is user-owned.
"""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Query, status

from threat_intelligence.api.deps import CurrentUser, DbSession
from threat_intelligence.api.feed_schemas import FeedItemRead
from threat_intelligence.api.intelligence_schemas import (
    AffectedProductRead,
    CvssMetricRead,
    EpssDetailRead,
    KevDetailRead,
    ReferenceRead,
    SourceRecordRead,
    VulnerabilityDetailRead,
    VulnerabilityListQuery,
    VulnerabilityPage,
    VulnerabilitySummary,
    WeaknessRead,
)
from threat_intelligence.api.routes.feed import source_names
from threat_intelligence.api.watchlist_schemas import WatchlistMatchRead
from threat_intelligence.ingestion.registry import SOURCES
from threat_intelligence.intelligence.queries import items_mentioning
from threat_intelligence.vulnerabilities.queries import (
    VulnerabilityFilters,
    get_vulnerability_detail,
    list_vulnerabilities,
    product_previews,
)
from threat_intelligence.watchlists.matching import (
    matched_vulnerability_ids,
    vulnerability_condition,
    vulnerability_matches,
)
from threat_intelligence.watchlists.service import list_entries

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])

RELATED_ITEMS = 10
IDENTIFIER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"


@router.get("")
def list_catalog(
    query: Annotated[VulnerabilityListQuery, Query()], db: DbSession, user: CurrentUser
) -> VulnerabilityPage:
    """List vulnerabilities with filters, search, deterministic sorting and bounded pages."""
    # The caller's own entries only (ADR 0003): watchlists are user-owned.
    entries = list_entries(db, user.id)
    listing = list_vulnerabilities(
        db,
        VulnerabilityFilters(
            text=query.q,
            severities=frozenset(item.value for item in query.severity),
            source=query.source,
            published_from=query.published_from,
            published_to=query.published_to,
            modified_from=query.modified_from,
            modified_to=query.modified_to,
            include_rejected=query.include_rejected,
            cvss_min=query.cvss_min,
            cvss_max=query.cvss_max,
            vendor=query.vendor,
            product=query.product,
            kev=query.kev,
            epss_min=query.epss_min,
            epss_max=query.epss_max,
            watchlist_condition=vulnerability_condition(entries) if query.watchlist else None,
        ),
        query.sort,
        offset=(query.page - 1) * query.page_size,
        limit=query.page_size,
    )
    watched = matched_vulnerability_ids(db, entries, [item.id for item in listing.items])
    return VulnerabilityPage(
        items=[
            VulnerabilitySummary.build(
                item,
                listing.sources.get(item.id, []),
                listing.products.get(item.id),
                listing.kev.get(item.cve_id) if item.cve_id else None,
                listing.epss.get(item.cve_id) if item.cve_id else None,
            ).model_copy(update={"watchlist_match": item.id in watched})
            for item in listing.items
        ],
        page=query.page,
        page_size=query.page_size,
        total=listing.total,
    )


@router.get(
    "/{identifier}",
    responses={status.HTTP_404_NOT_FOUND: {"description": "Vulnerability not found"}},
)
def get_vulnerability(
    identifier: Annotated[
        str,
        Path(
            pattern=IDENTIFIER_PATTERN,
            description="Canonical identifier or CVE identifier, case-insensitive.",
        ),
    ],
    db: DbSession,
    user: CurrentUser,
) -> VulnerabilityDetailRead:
    detail = get_vulnerability_detail(db, identifier)
    if detail is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Vulnerability not found")
    sources = detail.record_sources
    entries = list_entries(db, user.id)
    by_id = {entry.id: entry for entry in entries}
    matches = vulnerability_matches(db, entries, detail.vulnerability.id)
    summary = VulnerabilitySummary.build(
        detail.vulnerability,
        list(dict.fromkeys(record.source for record in detail.source_records)),
        product_previews(db, [detail.vulnerability.id]).get(detail.vulnerability.id),
        detail.kev,
        detail.epss,
    )
    return VulnerabilityDetailRead(
        **summary.model_copy(update={"watchlist_match": bool(matches)}).model_dump(),
        cvss_metrics=[
            CvssMetricRead.build(row, sources[row.source_record_id]) for row in detail.cvss_metrics
        ],
        weaknesses=[
            WeaknessRead.build(row, sources[row.source_record_id]) for row in detail.weaknesses
        ],
        references=[
            ReferenceRead.build(row, sources[row.source_record_id]) for row in detail.references
        ],
        affected_products=[
            AffectedProductRead.build(row, sources[row.source_record_id])
            for row in detail.affected_products
        ],
        affected_products_total=detail.affected_products_total,
        affected_products_truncated=detail.affected_products_total > len(detail.affected_products),
        source_records=[
            SourceRecordRead.build(
                record, SOURCES[record.source].attribution if record.source in SOURCES else None
            )
            for record in detail.source_records
        ],
        kev_entry=KevDetailRead.build_detail(detail.kev, SOURCES["cisa_kev"].attribution)
        if detail.kev
        else None,
        epss_score=EpssDetailRead.build_detail(detail.epss, SOURCES["epss"].attribution)
        if detail.epss
        else None,
        related_intelligence=[
            FeedItemRead.build(item, source_names())
            for item in (
                items_mentioning(db, detail.vulnerability.cve_id, RELATED_ITEMS)
                if detail.vulnerability.cve_id
                else []
            )
        ],
        watchlist_matches=[
            WatchlistMatchRead.build(match, by_id[match.entry_id]) for match in matches
        ],
    )
