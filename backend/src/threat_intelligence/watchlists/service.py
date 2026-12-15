"""Owner-scoped watchlist operations.

Every function takes the owner explicitly and filters by it in the same statement that
reads or changes rows, so another user's entry behaves exactly like a missing one.
"""

import re
import uuid
from dataclasses import dataclass

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from threat_intelligence.watchlists.models import WatchKind, WatchlistEntry

MAX_ENTRIES_PER_USER = 100
_WHITESPACE = re.compile(r"\s+")


class DuplicateEntryError(Exception):
    pass


class WatchlistFullError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class NewEntry:
    kind: WatchKind
    vendor: str | None = None
    product: str | None = None
    ecosystem: str | None = None
    keyword: str | None = None


def normalize_keyword(value: str) -> str:
    return _WHITESPACE.sub(" ", value).strip()


def entry_key(entry: NewEntry) -> str:
    if entry.kind == WatchKind.VENDOR:
        return f"vendor:{entry.vendor}"
    if entry.kind == WatchKind.PRODUCT:
        return f"product:{entry.vendor}:{entry.product}"
    if entry.kind == WatchKind.ECOSYSTEM:
        return f"ecosystem:{entry.ecosystem}"
    return f"keyword:{(entry.keyword or '').lower()}"


def list_entries(db: Session, owner: uuid.UUID) -> list[WatchlistEntry]:
    return list(
        db.scalars(
            select(WatchlistEntry)
            .where(WatchlistEntry.user_id == owner)
            .order_by(WatchlistEntry.created_at, WatchlistEntry.id)
        )
    )


def create_entry(db: Session, owner: uuid.UUID, entry: NewEntry) -> WatchlistEntry:
    count = db.scalar(
        select(func.count()).select_from(WatchlistEntry).where(WatchlistEntry.user_id == owner)
    )
    if (count or 0) >= MAX_ENTRIES_PER_USER:
        raise WatchlistFullError
    row = WatchlistEntry(
        user_id=owner,
        kind=entry.kind.value,
        vendor=entry.vendor,
        product=entry.product,
        ecosystem=entry.ecosystem,
        keyword=entry.keyword,
        key=entry_key(entry),
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise DuplicateEntryError from None
    return row


def delete_entry(db: Session, owner: uuid.UUID, entry_id: uuid.UUID) -> bool:
    result = db.execute(
        delete(WatchlistEntry).where(WatchlistEntry.id == entry_id, WatchlistEntry.user_id == owner)
    )
    db.commit()
    return bool(getattr(result, "rowcount", 0))
