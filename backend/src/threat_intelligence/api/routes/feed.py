"""Intelligence feed: advisories, vendor announcements and news from vetted feeds.

Public intelligence shared by all users; watchlist relevance uses the caller's own
watchlist only. Read-only: items are collected by the scheduler, never through the API.
"""

from typing import Annotated

from fastapi import APIRouter, Query

from threat_intelligence.api.deps import CurrentUser, DbSession
from threat_intelligence.api.feed_schemas import FeedItemRead, FeedPage, FeedQuery, Relevance
from threat_intelligence.ingestion.registry import SOURCES
from threat_intelligence.intelligence.queries import FeedFilters, list_feed, matching_item_ids
from threat_intelligence.watchlists.matching import (
    feed_condition,
    feed_identifier_condition,
    feed_text_condition,
)
from threat_intelligence.watchlists.service import list_entries

router = APIRouter(prefix="/feed", tags=["intelligence feed"])


def source_names() -> dict[str, tuple[str, str]]:
    return {name: (item.display_name, item.attribution) for name, item in SOURCES.items()}


@router.get("")
def get_feed(query: Annotated[FeedQuery, Query()], db: DbSession, user: CurrentUser) -> FeedPage:
    entries = list_entries(db, user.id)
    listing = list_feed(
        db,
        FeedFilters(
            text=query.q,
            sources=frozenset(query.source),
            categories=frozenset(category.value for category in query.category),
            published_from=query.published_from,
            published_to=query.published_to,
            cve=query.cve.upper() if query.cve else None,
            watchlist_condition=feed_condition(entries) if query.watchlist else None,
        ),
        offset=(query.page - 1) * query.page_size,
        limit=query.page_size,
    )
    ids = [story.item.id for story in listing.stories]
    identifier = (
        matching_item_ids(db, feed_identifier_condition(entries), ids) if entries else set()
    )
    text = matching_item_ids(db, feed_text_condition(entries), ids) if entries else set()

    def relevance(item_id: object) -> Relevance | None:
        if item_id in identifier:
            return "identifier"
        return "text" if item_id in text else None

    names = source_names()
    return FeedPage(
        items=[
            FeedItemRead.build(story.item, names, story.also_reported_by, relevance(story.item.id))
            for story in listing.stories
        ],
        page=query.page,
        page_size=query.page_size,
        total=listing.total,
    )
