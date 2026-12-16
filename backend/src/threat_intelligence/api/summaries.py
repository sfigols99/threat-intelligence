"""Vulnerability list items with their context, fetched in a fixed number of queries."""

from collections.abc import Sequence

from sqlalchemy.orm import Session

from threat_intelligence.api.intelligence_schemas import VulnerabilitySummary
from threat_intelligence.exploitation.queries import epss_scores_for, kev_entries_for
from threat_intelligence.vulnerabilities.models import Vulnerability
from threat_intelligence.vulnerabilities.queries import product_previews, sources_for
from threat_intelligence.watchlists.matching import matched_vulnerability_ids
from threat_intelligence.watchlists.models import WatchlistEntry


def build_summaries(
    db: Session, items: Sequence[Vulnerability], entries: Sequence[WatchlistEntry]
) -> list[VulnerabilitySummary]:
    """Sources, products, KEV, EPSS and watchlist flags for a list, without N+1 queries."""
    if not items:
        return []
    ids = [item.id for item in items]
    cve_ids = [item.cve_id for item in items if item.cve_id]
    sources = sources_for(db, items)
    products = product_previews(db, ids)
    kev = kev_entries_for(db, cve_ids)
    epss = epss_scores_for(db, cve_ids)
    watched = matched_vulnerability_ids(db, entries, ids)
    return [
        VulnerabilitySummary.build(
            item,
            sources.get(item.id, []),
            products.get(item.id),
            kev.get(item.cve_id) if item.cve_id else None,
            epss.get(item.cve_id) if item.cve_id else None,
        ).model_copy(update={"watchlist_match": item.id in watched})
        for item in items
    ]
