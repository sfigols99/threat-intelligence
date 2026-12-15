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

from threat_intelligence.ingestion.connector import RecordFailure, SourcePage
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


def db_error_fields(exc: Exception) -> dict[str, Any]:
    """Error class and SQLSTATE only: messages can contain statement parameters (record data)."""
    original = getattr(exc, "orig", None)
    return {
        "error_type": type(exc).__name__,
        "driver_error_type": type(original).__name__ if original is not None else None,
        "sqlstate": getattr(original, "sqlstate", None),
    }
