"""Overview dashboard for the signed-in user (public intelligence plus the user's watchlist)."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Query

from threat_intelligence.api.dashboard_schemas import (
    CoverageRead,
    DashboardQuery,
    DashboardRead,
    MetricRead,
    TrendBucketRead,
    TrendRead,
)
from threat_intelligence.api.deps import CurrentUser, DbSession, Resources
from threat_intelligence.api.feed_schemas import FeedItemRead
from threat_intelligence.api.intelligence_schemas import SourceStatusRead
from threat_intelligence.api.routes.feed import source_names
from threat_intelligence.api.summaries import build_summaries
from threat_intelligence.dashboard.metrics import TimeRange, build_overview
from threat_intelligence.ingestion.status import all_source_statuses
from threat_intelligence.intelligence.queries import FeedFilters, list_feed, matching_item_ids
from threat_intelligence.watchlists.matching import feed_identifier_condition, feed_text_condition
from threat_intelligence.watchlists.service import list_entries

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

INTELLIGENCE_ITEMS = 6


@router.get("")
def get_dashboard(
    query: Annotated[DashboardQuery, Query()],
    db: DbSession,
    resources: Resources,
    user: CurrentUser,
) -> DashboardRead:
    now = datetime.now(UTC)
    entries = list_entries(db, user.id)
    overview = build_overview(db, query.range, entries, now)
    stories = list_feed(db, FeedFilters(), offset=0, limit=INTELLIGENCE_ITEMS).stories
    ids = [story.item.id for story in stories]
    identifier = (
        matching_item_ids(db, feed_identifier_condition(entries), ids) if entries else set()
    )
    text = matching_item_ids(db, feed_text_condition(entries), ids) if entries else set()
    names = source_names()
    return DashboardRead(
        generated_at=overview.generated_at,
        range=overview.range,
        start=overview.start,
        coverage=CoverageRead(
            catalog_since=overview.coverage.catalog_since,
            nvd_synced_through=overview.coverage.nvd_synced_through,
            kev_synced_through=overview.coverage.kev_synced_through,
            epss_synced_through=overview.coverage.epss_synced_through,
        ),
        metrics=[
            MetricRead(
                key=metric.key,
                label=metric.label,
                definition=metric.definition,
                value=metric.value,
                status=metric.status,
                reason=metric.reason,
            )
            for metric in overview.metrics
        ],
        trend=TrendRead(
            bucket="hour" if query.range == TimeRange.DAY else "day",
            buckets=[
                TrendBucketRead(start=b.start, total=b.total, by_severity=b.by_severity)
                for b in overview.trend
            ],
        ),
        severity_distribution=overview.severity_distribution,
        recent_published=build_summaries(db, overview.recent_published, entries),
        recent_updated=build_summaries(db, overview.recent_updated, entries),
        recently_exploited=build_summaries(db, overview.recently_exploited, entries),
        watchlist_matches=build_summaries(db, overview.watchlist_matches, entries)
        if overview.watchlist_matches is not None
        else None,
        intelligence=[
            FeedItemRead.build(
                story.item,
                names,
                story.also_reported_by,
                "identifier"
                if story.item.id in identifier
                else "text"
                if story.item.id in text
                else None,
            )
            for story in stories
        ],
        sources=[
            SourceStatusRead.build(item)
            for item in all_source_statuses(db, resources.settings, now)
        ],
    )
