"""How the synchronization engine stores one page of a source's records.

Each source has a page store. It writes the page's records inside the engine's page
transaction and reports what changed; the engine adds the counts to the run and commits
them together with the next checkpoint. Stores flush but never commit.
"""

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session

from threat_intelligence.exploitation.domain import EpssRecord, KevRecord
from threat_intelligence.exploitation.store import (
    mark_kev_removals,
    upsert_epss_scores,
    upsert_kev_entry,
)
from threat_intelligence.ingestion.connector import RecordFailure, SourcePage
from threat_intelligence.intelligence.domain import FeedItemRecord
from threat_intelligence.intelligence.store import upsert_feed_item
from threat_intelligence.vulnerabilities.domain import SourceVulnerability
from threat_intelligence.vulnerabilities.store import (
    CanonicalConflictError,
    UpsertOutcome,
    upsert_source_vulnerability,
)

logger = logging.getLogger(__name__)

# Errors caused by the record itself, which would recur on every attempt: constraint
# violations (IntegrityError), values the database rejects (DataError) and identifier
# collisions. Only these skip a record. Concurrent writers cannot cause them: each source
# is written under its own lock and canonical rows are created with ON CONFLICT DO NOTHING.
PERMANENT_RECORD_ERRORS: tuple[type[Exception], ...] = (
    IntegrityError,
    DataError,
    CanonicalConflictError,
)


@dataclass(slots=True)
class StoreResult:
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    failures: list[RecordFailure] = field(default_factory=list)

    def count(self, outcome: UpsertOutcome) -> None:
        if outcome == UpsertOutcome.CREATED:
            self.created += 1
        elif outcome == UpsertOutcome.UPDATED:
            self.updated += 1
        else:
            # Unchanged, or older than the stored record (nothing written).
            self.unchanged += 1


type PageStore[R] = Callable[[Session, SourcePage[R], datetime], StoreResult]


def store_each[R](
    db: Session,
    records: Sequence[R],
    upsert: Callable[[Session, R, datetime], UpsertOutcome],
    record_id: Callable[[R], str],
    fetched_at: datetime,
    *,
    source: str,
) -> StoreResult:
    """Upsert records one by one, each in a savepoint.

    A permanent data error skips only that record. Any other error propagates, so the
    engine rolls the page back with its checkpoint and no record is lost.
    """
    result = StoreResult()
    for record in records:
        try:
            with db.begin_nested():
                result.count(upsert(db, record, fetched_at))
        except PERMANENT_RECORD_ERRORS as exc:
            result.failures.append(
                RecordFailure(record_id(record), f"storage error: {type(exc).__name__}")
            )
            logger.warning(
                "could not store record",
                extra={"source": source, "record_id": record_id(record), **db_error_fields(exc)},
            )
    return result


def store_vulnerability_page(
    db: Session, page: SourcePage[SourceVulnerability], fetched_at: datetime
) -> StoreResult:
    """Page store of vulnerability record sources (NVD)."""
    return store_each(
        db,
        page.records,
        lambda session, record, at: upsert_source_vulnerability(session, record, at),
        lambda record: record.source_record_id,
        fetched_at,
        source=page.records[0].source if page.records else "unknown",
    )


def store_kev_page(db: Session, page: SourcePage[KevRecord], fetched_at: datetime) -> StoreResult:
    """Page store of the CISA KEV catalog: upsert every entry, then apply removals.

    Removals are applied only for a complete snapshot. Entries that failed validation
    count as listed, so a malformed entry is never mistaken for a removal.
    """
    result = store_each(
        db,
        page.records,
        upsert_kev_entry,
        lambda record: record.cve_id,
        fetched_at,
        source="cisa_kev",
    )
    if page.complete_snapshot:
        listed = {record.cve_id for record in page.records}
        listed.update(
            failure.record_id
            for failure in (*page.failures, *result.failures)
            if failure.record_id is not None
        )
        result.updated += mark_kev_removals(db, listed, fetched_at)
    return result


def store_epss_page(db: Session, page: SourcePage[EpssRecord], fetched_at: datetime) -> StoreResult:
    """Page store of EPSS scores: one bulk upsert per page.

    If the database rejects the batch for its content, the page is retried record by
    record so that only the offending records are skipped.
    """
    try:
        with db.begin_nested():
            created, updated = upsert_epss_scores(db, page.records, fetched_at)
    except PERMANENT_RECORD_ERRORS:
        return store_each(
            db,
            page.records,
            _upsert_one_epss,
            lambda record: record.cve_id,
            fetched_at,
            source="epss",
        )
    return StoreResult(
        created=created, updated=updated, unchanged=len(page.records) - created - updated
    )


def _upsert_one_epss(db: Session, record: EpssRecord, fetched_at: datetime) -> UpsertOutcome:
    created, updated = upsert_epss_scores(db, [record], fetched_at)
    if created:
        return UpsertOutcome.CREATED
    return UpsertOutcome.UPDATED if updated else UpsertOutcome.UNCHANGED


def store_feed_page(
    db: Session, page: SourcePage[FeedItemRecord], fetched_at: datetime
) -> StoreResult:
    """Page store of intelligence feeds. Items that leave a feed are kept (feeds roll)."""
    return store_each(
        db,
        page.records,
        upsert_feed_item,
        lambda record: record.item_key[:64],
        fetched_at,
        source=page.records[0].source if page.records else "feed",
    )


def db_error_fields(exc: Exception) -> dict[str, Any]:
    """Error class and SQLSTATE only: messages can contain statement parameters (record data)."""
    original = getattr(exc, "orig", None)
    return {
        "error_type": type(exc).__name__,
        "driver_error_type": type(original).__name__ if original is not None else None,
        "sqlstate": getattr(original, "sqlstate", None),
    }
