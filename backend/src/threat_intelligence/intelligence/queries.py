"""Read queries for the intelligence feed. All user input reaches SQL as bound parameters."""

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import ColumnElement, Select, cast, func, select
from sqlalchemy.dialects.postgresql import REGCONFIG
from sqlalchemy.orm import Session

from threat_intelligence.intelligence.models import IntelligenceItem
from threat_intelligence.vulnerabilities.store import SEARCH_CONFIG


@dataclass(frozen=True, slots=True)
class FeedFilters:
    text: str | None = None
    sources: frozenset[str] = frozenset()
    categories: frozenset[str] = frozenset()
    published_from: datetime | None = None
    published_to: datetime | None = None
    # Items that mention this CVE identifier.
    cve: str | None = None
    # Restricts results to a precomputed condition (the caller's watchlist).
    watchlist_condition: ColumnElement[bool] | None = None


@dataclass(frozen=True, slots=True)
class FeedStory:
    """One story: the earliest item of its deduplication group and the other reports."""

    item: IntelligenceItem
    also_reported_by: list[IntelligenceItem] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class FeedListing:
    stories: list[FeedStory]
    total: int


def _apply(statement: Select[Any], filters: FeedFilters) -> Select[Any]:
    if filters.text:
        query = func.websearch_to_tsquery(cast(SEARCH_CONFIG, REGCONFIG), filters.text.strip())
        statement = statement.where(IntelligenceItem.search_vector.op("@@")(query))
    if filters.sources:
        statement = statement.where(IntelligenceItem.source.in_(sorted(filters.sources)))
    if filters.categories:
        statement = statement.where(IntelligenceItem.category.in_(sorted(filters.categories)))
    if filters.published_from:
        statement = statement.where(IntelligenceItem.sort_at >= filters.published_from)
    if filters.published_to:
        statement = statement.where(IntelligenceItem.sort_at <= filters.published_to)
    if filters.cve:
        statement = statement.where(IntelligenceItem.cve_ids.contains([filters.cve]))
    if filters.watchlist_condition is not None:
        statement = statement.where(filters.watchlist_condition)
    return statement


def list_feed(db: Session, filters: FeedFilters, offset: int, limit: int) -> FeedListing:
    """Deduplicated stories, newest first. A story is represented by its earliest report
    among the items that match the filters; every other report is listed with it."""
    ranked = _apply(
        select(
            IntelligenceItem.id,
            IntelligenceItem.sort_at,
            func.row_number()
            .over(
                partition_by=IntelligenceItem.dedup_key,
                order_by=(
                    IntelligenceItem.sort_at.asc(),
                    IntelligenceItem.source,
                    IntelligenceItem.id,
                ),
            )
            .label("rank"),
        ),
        filters,
    ).subquery()
    representatives = select(ranked.c.id, ranked.c.sort_at).where(ranked.c.rank == 1)
    total = db.scalar(select(func.count()).select_from(representatives.subquery())) or 0
    page_ids = list(
        db.scalars(
            representatives.with_only_columns(ranked.c.id)
            .order_by(ranked.c.sort_at.desc(), ranked.c.id)
            .offset(offset)
            .limit(limit)
        )
    )
    items = {
        item.id: item
        for item in db.scalars(select(IntelligenceItem).where(IntelligenceItem.id.in_(page_ids)))
    }
    ordered = [items[item_id] for item_id in page_ids if item_id in items]
    others = _other_reports(db, ordered)
    return FeedListing(
        stories=[FeedStory(item, others.get(item.dedup_key, [])) for item in ordered],
        total=total,
    )


def _other_reports(
    db: Session, items: Sequence[IntelligenceItem]
) -> dict[str, list[IntelligenceItem]]:
    if not items:
        return {}
    shown = {item.id for item in items}
    result: dict[str, list[IntelligenceItem]] = defaultdict(list)
    for other in db.scalars(
        select(IntelligenceItem)
        .where(IntelligenceItem.dedup_key.in_({item.dedup_key for item in items}))
        .order_by(IntelligenceItem.sort_at, IntelligenceItem.source)
    ):
        if other.id not in shown:
            result[other.dedup_key].append(other)
    return result


def items_mentioning(db: Session, cve_id: str, limit: int) -> list[IntelligenceItem]:
    """Newest items that mention a CVE, one per story."""
    items: list[IntelligenceItem] = []
    seen: set[str] = set()
    for item in db.scalars(
        select(IntelligenceItem)
        .where(IntelligenceItem.cve_ids.contains([cve_id]))
        .order_by(IntelligenceItem.sort_at.desc(), IntelligenceItem.id)
        .limit(limit * 3)
    ):
        if item.dedup_key not in seen:
            seen.add(item.dedup_key)
            items.append(item)
        if len(items) == limit:
            break
    return items


def matching_item_ids(
    db: Session, condition: ColumnElement[bool], item_ids: Sequence[uuid.UUID]
) -> set[uuid.UUID]:
    if not item_ids:
        return set()
    return set(
        db.scalars(select(IntelligenceItem.id).where(IntelligenceItem.id.in_(item_ids), condition))
    )
