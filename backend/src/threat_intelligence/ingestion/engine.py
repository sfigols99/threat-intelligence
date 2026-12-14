"""Source synchronization engine.

One run of :func:`synchronize_source`:

1. Takes a PostgreSQL session-level advisory lock for the source. A second run for the
   same source returns immediately. The lock lives on its own connection, so it is
   released by the database if the worker dies, and a crash can never leave a stale lock.
2. Marks runs that a dead worker left in ``running`` as ``interrupted``.
3. Walks the time range from the source's cursor (``synced_through`` minus a small
   overlap, or the configured initial window) to the run's start time, in windows no
   longer than the source allows, page by page.
4. Anchors each new window as the checkpoint before requesting its first page, then
   commits each page together with the next checkpoint, so a failed or interrupted run
   resumes at exactly the same window and position. The cursor only advances once a
   window has been fully read.
5. Stops when the time budget is spent, reporting that more work remains.

Records are upserted idempotently (see ``vulnerabilities.store``), so re-reading a page
after an interruption, or overlapping windows, never duplicates data. A failed run
leaves previously collected data untouched.

Only permanent data errors skip a single record (see :data:`PERMANENT_RECORD_ERRORS`).
Any other database error is treated as transient: the whole page is rolled back, the
last committed checkpoint is kept and the run fails as retryable, so no record can be
lost behind an advanced cursor.
"""

import dataclasses
import hashlib
import logging
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection, Engine, text, update
from sqlalchemy.exc import DataError, IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from threat_intelligence.ingestion.connector import (
    RecordFailure,
    SourceConnector,
    SourceError,
    SourcePage,
    SyncWindow,
)
from threat_intelligence.ingestion.models import (
    IngestionRun,
    IngestionSourceState,
    RunStatus,
    RunTrigger,
)
from threat_intelligence.vulnerabilities.store import (
    CanonicalConflictError,
    UpsertOutcome,
    upsert_source_vulnerability,
)

logger = logging.getLogger(__name__)

LOCK_NAMESPACE = "threat_intelligence.ingestion"
MAX_FAILURE_SAMPLES = 20
MAX_ERROR_MESSAGE_LENGTH = 500
INTERRUPTED_MESSAGE = "The worker stopped before the run finished; the next run resumes it."
STORAGE_ERROR_MESSAGE = (
    "A database error interrupted the run; the next run resumes from the last stored page."
)

# Errors caused by the record itself, which would recur on every attempt: constraint
# violations (IntegrityError), values the database rejects (DataError) and identifier
# collisions. Only these skip a record. Concurrent writers cannot cause them: each source
# is written under its own lock and canonical rows are created with ON CONFLICT DO NOTHING.
PERMANENT_RECORD_ERRORS: tuple[type[Exception], ...] = (
    IntegrityError,
    DataError,
    CanonicalConflictError,
)


def utcnow() -> datetime:
    return datetime.now(UTC)


# --- Locking -------------------------------------------------------------------------


def lock_key(source: str) -> int:
    digest = hashlib.sha256(f"{LOCK_NAMESPACE}:{source}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


@contextmanager
def source_lock(engine: Engine, source: str) -> Iterator[bool]:
    """Try to take the source's advisory lock; yields whether it was acquired."""
    key = lock_key(source)
    with engine.connect() as raw_connection:
        connection = raw_connection.execution_options(isolation_level="AUTOCOMMIT")
        acquired = bool(connection.scalar(text("SELECT pg_try_advisory_lock(:key)"), {"key": key}))
        try:
            yield acquired
        finally:
            if acquired:
                # If the connection is gone, the database has already released the lock.
                with suppress(SQLAlchemyError):
                    connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": key})


def is_source_locked(connection: Connection | Session, source: str) -> bool:
    """Whether any session in this database holds the source's lock (a run is active)."""
    key = lock_key(source)
    unsigned = key & 0xFFFFFFFFFFFFFFFF
    return bool(
        connection.scalar(
            text(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'"
                " AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"
                " AND classid::bigint = :classid AND objid::bigint = :objid"
                " AND objsubid = 1 AND granted)"
            ),
            {"classid": unsigned >> 32, "objid": unsigned & 0xFFFFFFFF},
        )
    )


# --- Results -------------------------------------------------------------------------


@dataclass(slots=True)
class RunCounters:
    pages: int = 0
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    failed: int = 0
    failure_samples: list[dict[str, str]] = field(default_factory=list)

    @property
    def processed(self) -> int:
        return self.created + self.updated + self.unchanged + self.failed

    def copy(self) -> "RunCounters":
        return dataclasses.replace(self, failure_samples=list(self.failure_samples))

    @classmethod
    def from_run(cls, run: IngestionRun) -> "RunCounters":
        """The totals persisted on the run row, which are the source of truth."""
        return cls(
            pages=run.pages_fetched,
            created=run.records_created,
            updated=run.records_updated,
            unchanged=run.records_unchanged,
            failed=run.records_failed,
            failure_samples=list(run.failure_samples or []),
        )

    def record_failure(self, failure: RecordFailure) -> None:
        self.failed += 1
        if len(self.failure_samples) < MAX_FAILURE_SAMPLES:
            self.failure_samples.append(
                {"record_id": failure.record_id or "unknown", "reason": failure.reason[:200]}
            )


@dataclass(frozen=True, slots=True)
class SyncResult:
    source: str
    status: str
    run_id: uuid.UUID | None = None
    skipped_reason: str | None = None
    more_work_remaining: bool = False
    retryable: bool = False
    error_code: str | None = None
    counters: RunCounters = field(default_factory=RunCounters)

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status": self.status,
            "run_id": str(self.run_id) if self.run_id else None,
            "skipped_reason": self.skipped_reason,
            "more_work_remaining": self.more_work_remaining,
            "error_code": self.error_code,
            "pages": self.counters.pages,
            "processed": self.counters.processed,
            "created": self.counters.created,
            "updated": self.counters.updated,
            "unchanged": self.counters.unchanged,
            "failed": self.counters.failed,
        }


SKIPPED = "skipped"


# --- Engine --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SyncOptions:
    trigger: RunTrigger
    initial_window: timedelta
    budget_seconds: float
    # Scheduled runs are skipped while the data is newer than this (None: never skip).
    not_due_within: timedelta | None = None
    task_id: str | None = None
    # Exceptions that mean "stopped from outside" (e.g. a task time limit) rather than failed.
    interrupt_on: tuple[type[BaseException], ...] = ()


def synchronize_source(
    *,
    engine: Engine,
    session_factory: sessionmaker[Session],
    connector: SourceConnector,
    options: SyncOptions,
    clock: Callable[[], datetime] = utcnow,
    monotonic: Callable[[], float] = time.monotonic,
) -> SyncResult:
    source = connector.name
    with source_lock(engine, source) as acquired:
        if not acquired:
            logger.info("synchronization already in progress", extra={"source": source})
            return SyncResult(source=source, status=SKIPPED, skipped_reason="already_running")
        run = _Run(session_factory, connector, options, clock, monotonic)
        return run.execute()


class _Run:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        connector: SourceConnector,
        options: SyncOptions,
        clock: Callable[[], datetime],
        monotonic: Callable[[], float],
    ) -> None:
        self.session_factory = session_factory
        self.connector = connector
        self.source = connector.name
        self.options = options
        self.clock = clock
        self.monotonic = monotonic
        self.counters = RunCounters()
        self.run_id: uuid.UUID | None = None

    def execute(self) -> SyncResult:
        if self._not_due():
            logger.info("synchronization not due yet", extra={"source": self.source})
            return SyncResult(source=self.source, status=SKIPPED, skipped_reason="not_due")

        sync_end = self._start()
        started = self.monotonic()
        status = RunStatus.SUCCEEDED
        retryable = False
        error_code: str | None = None
        error_message: str | None = None
        more_work = False
        try:
            more_work = self._sync_until(sync_end, started)
        except SourceError as exc:
            status, retryable = RunStatus.FAILED, exc.retryable
            error_code, error_message = exc.code, str(exc)
            logger.warning(
                "source synchronization failed",
                extra={"source": self.source, "run_id": str(self.run_id), "error_code": exc.code},
            )
        except self.options.interrupt_on:
            status = RunStatus.INTERRUPTED
            error_code, error_message = "time_limit", "The run reached its time limit."
            logger.warning("synchronization interrupted", extra={"source": self.source})
        except SQLAlchemyError as exc:
            # The failed page was rolled back with its checkpoint; nothing was skipped.
            status, retryable = RunStatus.FAILED, True
            error_code, error_message = "storage_unavailable", STORAGE_ERROR_MESSAGE
            logger.warning(
                "storage failed during synchronization",
                extra={"source": self.source, "run_id": str(self.run_id), **_db_error_fields(exc)},
            )
        except Exception:
            status = RunStatus.FAILED
            error_code, error_message = "internal_error", "Unexpected error; see worker logs."
            logger.exception("synchronization failed unexpectedly", extra={"source": self.source})

        status = self._finish(status, error_code, error_message, more_work, started)
        logger.info(
            "synchronization finished",
            extra={
                "source": self.source,
                "run_id": str(self.run_id),
                "status": status.value,
                "more_work_remaining": more_work,
                # Prefixed: "created" is a reserved LogRecord attribute.
                "pages_fetched": self.counters.pages,
                "records_processed": self.counters.processed,
                "records_created": self.counters.created,
                "records_updated": self.counters.updated,
                "records_unchanged": self.counters.unchanged,
                "records_failed": self.counters.failed,
            },
        )
        return SyncResult(
            source=self.source,
            status=status.value,
            run_id=self.run_id,
            more_work_remaining=more_work,
            retryable=retryable,
            error_code=error_code,
            counters=self.counters,
        )

    def _not_due(self) -> bool:
        if self.options.not_due_within is None:
            return False
        with self.session_factory() as db:
            state = db.get(IngestionSourceState, self.source)
        return (
            state is not None
            and state.checkpoint is None
            and state.synced_through is not None
            and self.clock() - state.synced_through < self.options.not_due_within
        )

    def _start(self) -> datetime:
        now = self.clock()
        with self.session_factory() as db:
            # We hold the lock, so any run still marked running belongs to a dead worker.
            db.execute(
                update(IngestionRun)
                .where(IngestionRun.source == self.source, IngestionRun.status == RunStatus.RUNNING)
                .values(
                    status=RunStatus.INTERRUPTED,
                    finished_at=now,
                    error_code="interrupted",
                    error_message=INTERRUPTED_MESSAGE,
                )
            )
            state = db.get(IngestionSourceState, self.source, with_for_update=True)
            if state is None:
                state = IngestionSourceState(source=self.source, consecutive_failures=0)
                db.add(state)
            state.last_attempt_at = now
            state.updated_at = now
            run = IngestionRun(
                source=self.source,
                trigger=self.options.trigger.value,
                status=RunStatus.RUNNING.value,
                started_at=now,
                task_id=self.options.task_id,
            )
            db.add(run)
            db.commit()
            self.run_id = run.id
        logger.info(
            "synchronization started",
            extra={
                "source": self.source,
                "run_id": str(self.run_id),
                "trigger": self.options.trigger.value,
            },
        )
        return now

    def _sync_until(self, sync_end: datetime, started: float) -> bool:
        """Process pages until caught up (False) or out of budget with work left (True)."""
        while True:
            position = self._next_position(sync_end)
            if position is None:
                return False
            if self.counters.pages and self.monotonic() - started >= self.options.budget_seconds:
                return True
            window, start_index = position
            page = self.connector.fetch_page(window, start_index)
            self._store_page(window, page)

    def _next_position(self, sync_end: datetime) -> tuple[SyncWindow, int] | None:
        with self.session_factory() as db:
            state = db.get_one(IngestionSourceState, self.source, with_for_update=True)
            checkpoint = _parse_checkpoint(state.checkpoint)
            if checkpoint is not None:
                return checkpoint
            if state.synced_through is not None and state.synced_through >= sync_end:
                return None
            if state.synced_through is None:
                start = sync_end - self.options.initial_window
            else:
                start = state.synced_through - self.connector.window_overlap
            window = SyncWindow(start, min(start + self.connector.max_window, sync_end))
            # Anchor the window before its first request. Otherwise a retry after a failed
            # first page would recompute it from a later clock and drop its oldest records.
            state.checkpoint = _checkpoint(window, 0)
            state.updated_at = self.clock()
            db.commit()
            return window, 0

    def _store_page(self, window: SyncWindow, page: SourcePage) -> None:
        fetched_at = self.clock()
        outcomes: Counter[UpsertOutcome] = Counter()
        failures = list(page.failures)
        with self.session_factory() as db:
            for record in page.records:
                try:
                    with db.begin_nested():
                        outcomes[upsert_source_vulnerability(db, record, fetched_at)] += 1
                except PERMANENT_RECORD_ERRORS as exc:
                    # Any other error propagates: the page and its checkpoint roll back.
                    failures.append(
                        RecordFailure(
                            record.source_record_id, f"storage error: {type(exc).__name__}"
                        )
                    )
                    logger.warning(
                        "could not store record",
                        extra={
                            "source": self.source,
                            "record_id": record.source_record_id,
                            **_db_error_fields(exc),
                        },
                    )
            # Stage this page's counts on the persisted totals: they become the run's totals
            # only if this transaction commits.
            run = db.get_one(IngestionRun, self.run_id, with_for_update=True)
            staged = RunCounters.from_run(run)
            for failure in failures:
                staged.record_failure(failure)
            staged.pages += 1
            staged.created += outcomes[UpsertOutcome.CREATED]
            staged.updated += outcomes[UpsertOutcome.UPDATED]
            staged.unchanged += outcomes[UpsertOutcome.UNCHANGED] + outcomes[UpsertOutcome.STALE]

            state = db.get_one(IngestionSourceState, self.source, with_for_update=True)
            if page.next_start_index is None:
                if state.synced_through is None or window.end > state.synced_through:
                    state.synced_through = window.end
                state.checkpoint = None
            else:
                state.checkpoint = _checkpoint(window, page.next_start_index)
            state.updated_at = self.clock()
            if run.window_start is None or window.start < run.window_start:
                run.window_start = window.start
            if run.window_end is None or window.end > run.window_end:
                run.window_end = window.end
            # The totals are written in the same transaction as the page and its checkpoint,
            # so the stored run counts exactly the durable writes.
            _copy_counters(run, staged)
            db.commit()
        # A cache for the budget check only. If the commit raised after the database had
        # committed, the persisted totals stay authoritative (see _finish).
        self.counters = staged
        for failure in failures:
            logger.warning(
                "skipped invalid source record",
                extra={
                    "source": self.source,
                    "record_id": failure.record_id,
                    "reason": failure.reason,
                },
            )

    def _finish(
        self,
        status: RunStatus,
        error_code: str | None,
        error_message: str | None,
        more_work: bool,
        started: float,
    ) -> RunStatus:
        """Record the outcome and return the final status.

        Statistics are not written here: each page stored them with its records, so the run
        row is the source of truth. They are read back for the result and logs, which
        keeps them right even when a page commit succeeded but its acknowledgement was lost.
        """
        now = self.clock()
        try:
            with self.session_factory() as db:
                run = db.get_one(IngestionRun, self.run_id, with_for_update=True)
                state = db.get_one(IngestionSourceState, self.source, with_for_update=True)
                self.counters = RunCounters.from_run(run)
                status = _final_status(status, self.counters)
                run.status = status.value
                run.finished_at = now
                run.duration_ms = int((self.monotonic() - started) * 1000)
                run.more_work_remaining = more_work
                run.error_code = error_code
                run.error_message = (
                    error_message[:MAX_ERROR_MESSAGE_LENGTH] if error_message else None
                )
                if status in {RunStatus.SUCCEEDED, RunStatus.PARTIALLY_SUCCEEDED}:
                    state.last_success_at = now
                    state.consecutive_failures = 0
                else:
                    state.last_failure_at = now
                    state.consecutive_failures += 1
                state.updated_at = now
                db.commit()
        except SQLAlchemyError:
            # The run stays "running" and is marked interrupted by the next run.
            logger.exception("could not record the end of a run", extra={"source": self.source})
            return _final_status(status, self.counters)
        return status


def _final_status(status: RunStatus, counters: RunCounters) -> RunStatus:
    if status == RunStatus.SUCCEEDED and counters.failed:
        return RunStatus.PARTIALLY_SUCCEEDED
    return status


def _checkpoint(window: SyncWindow, start_index: int) -> dict[str, Any]:
    return {
        "window_start": window.start.isoformat(),
        "window_end": window.end.isoformat(),
        "start_index": start_index,
    }


def _copy_counters(run: IngestionRun, counters: RunCounters) -> None:
    run.pages_fetched = counters.pages
    run.records_processed = counters.processed
    run.records_created = counters.created
    run.records_updated = counters.updated
    run.records_unchanged = counters.unchanged
    run.records_failed = counters.failed
    run.failure_samples = list(counters.failure_samples) or None


def _db_error_fields(exc: Exception) -> dict[str, str | None]:
    """Error class and SQLSTATE only: messages can contain statement parameters (record data)."""
    original = getattr(exc, "orig", None)
    return {
        "error_type": type(exc).__name__,
        "driver_error_type": type(original).__name__ if original is not None else None,
        "sqlstate": getattr(original, "sqlstate", None),
    }


def _parse_checkpoint(checkpoint: dict[str, Any] | None) -> tuple[SyncWindow, int] | None:
    if not checkpoint:
        return None
    try:
        window = SyncWindow(
            datetime.fromisoformat(checkpoint["window_start"]),
            datetime.fromisoformat(checkpoint["window_end"]),
        )
        start_index = int(checkpoint["start_index"])
    except (KeyError, TypeError, ValueError):
        logger.warning("ignoring malformed synchronization checkpoint")
        return None
    if start_index < 0:
        return None
    return window, start_index
