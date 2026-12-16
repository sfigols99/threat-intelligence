"""Idempotent persistence of feed items. Functions flush but never commit."""

from datetime import datetime

from sqlalchemy import cast, func, select
from sqlalchemy.dialects.postgresql import REGCONFIG
from sqlalchemy.orm import Session

from threat_intelligence.intelligence.domain import FeedItemRecord, dedup_key
from threat_intelligence.intelligence.models import IntelligenceItem
from threat_intelligence.vulnerabilities.store import SEARCH_CONFIG, UpsertOutcome


def upsert_feed_item(db: Session, record: FeedItemRecord, fetched_at: datetime) -> UpsertOutcome:
    row = db.scalar(
        select(IntelligenceItem)
        .where(
            IntelligenceItem.source == record.source,
            IntelligenceItem.item_key == record.item_key,
        )
        .with_for_update()
    )
    if row is not None and row.content_hash == record.content_hash:
        row.last_fetched_at = fetched_at
        db.flush()
        return UpsertOutcome.UNCHANGED
    created = row is None
    if row is None:
        row = IntelligenceItem(
            source=record.source, item_key=record.item_key, first_seen_at=fetched_at
        )
        db.add(row)
    row.url = record.url
    row.dedup_key = dedup_key(record.url)
    row.title = record.title
    row.summary = record.summary
    row.category = record.category.value
    row.published_at = record.published_at
    row.source_updated_at = record.source_updated_at
    row.sort_at = record.published_at or row.first_seen_at or fetched_at
    row.cve_ids = list(record.cve_ids)
    row.search_vector = func.to_tsvector(
        cast(SEARCH_CONFIG, REGCONFIG),
        " ".join(part for part in (record.title, record.summary, " ".join(record.cve_ids)) if part),
    )
    row.content_hash = record.content_hash
    row.last_fetched_at = fetched_at
    row.last_changed_at = fetched_at
    db.flush()
    return UpsertOutcome.CREATED if created else UpsertOutcome.UPDATED
