"""Technology watchlist of the signed-in user. Every operation is scoped to that user."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Response, status

from threat_intelligence.api.deps import CurrentUser, DbSession
from threat_intelligence.api.watchlist_schemas import (
    TechnologyQuery,
    TechnologyRead,
    WatchlistEntryCreate,
    WatchlistEntryRead,
    WatchlistRead,
)
from threat_intelligence.watchlists.models import WatchKind
from threat_intelligence.watchlists.service import (
    DuplicateEntryError,
    NewEntry,
    WatchlistFullError,
    create_entry,
    delete_entry,
    list_entries,
)
from threat_intelligence.watchlists.technologies import entry_statistics, search_technologies

router = APIRouter(tags=["watchlist"])

RECENT = timedelta(days=7)


@router.get("/watchlist")
def get_watchlist(db: DbSession, user: CurrentUser) -> WatchlistRead:
    entries = list_entries(db, user.id)
    stats = entry_statistics(db, entries, datetime.now(UTC) - RECENT)
    return WatchlistRead(
        entries=[WatchlistEntryRead.build(entry, stats.get(entry.id)) for entry in entries]
    )


@router.post(
    "/watchlist",
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_409_CONFLICT: {"description": "Already followed, or the watchlist is full"}
    },
)
def add_watchlist_entry(
    payload: WatchlistEntryCreate, db: DbSession, user: CurrentUser
) -> WatchlistEntryRead:
    try:
        entry = create_entry(
            db,
            user.id,
            NewEntry(
                kind=payload.kind,
                vendor=payload.vendor,
                product=payload.product,
                ecosystem=payload.ecosystem,
                keyword=payload.keyword,
            ),
        )
    except DuplicateEntryError:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Already in your watchlist") from None
    except WatchlistFullError:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Watchlist limit reached") from None
    stats = entry_statistics(db, [entry], datetime.now(UTC) - RECENT)
    return WatchlistEntryRead.build(entry, stats.get(entry.id))


@router.delete(
    "/watchlist/{entry_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={status.HTTP_404_NOT_FOUND: {"description": "Entry not found"}},
)
def remove_watchlist_entry(entry_id: uuid.UUID, db: DbSession, user: CurrentUser) -> Response:
    # Another user's entry and a missing entry are indistinguishable (404).
    if not delete_entry(db, user.id, entry_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Entry not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/technologies")
def find_technologies(
    query: Annotated[TechnologyQuery, Query()], db: DbSession, _user: CurrentUser
) -> list[TechnologyRead]:
    """CPE vendor, product or target-software names that sources list as vulnerable."""
    return [
        TechnologyRead.build(item)
        for item in search_technologies(db, query.q, WatchKind(query.kind), query.limit)
    ]
