"""Read-side view of ingestion: per-source status, freshness and recent runs."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from threat_intelligence.config import Settings
from threat_intelligence.ingestion.engine import is_source_locked
from threat_intelligence.ingestion.models import IngestionRun, IngestionSourceState, RunStatus
from threat_intelligence.ingestion.registry import SOURCES, SourceDefinition
from threat_intelligence.vulnerabilities.models import VulnerabilitySourceRecord


class Freshness(StrEnum):
    FRESH = "fresh"
    STALE = "stale"
    # Never synchronized successfully: freshness cannot be known.
    UNKNOWN = "unknown"


class SyncStatus(StrEnum):
    NEVER_RUN = "never_run"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIALLY_SUCCEEDED = "partially_succeeded"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


@dataclass(frozen=True, slots=True)
class SourceStatus:
    definition: SourceDefinition
    enabled: bool
    status: SyncStatus
    freshness: Freshness
    stale_after: timedelta
    sync_interval: timedelta
    synced_through: datetime | None
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    last_failure_at: datetime | None
    consecutive_failures: int
    record_count: int
    last_run: IngestionRun | None


def stale_after(interval: timedelta) -> timedelta:
    """Data is stale once two scheduled synchronizations have been missed."""
    return 2 * interval


def freshness(synced_through: datetime | None, threshold: timedelta, now: datetime) -> Freshness:
    if synced_through is None:
        return Freshness.UNKNOWN
    return Freshness.FRESH if now - synced_through <= threshold else Freshness.STALE


def _sync_status(db: Session, source: str, last_run: IngestionRun | None) -> SyncStatus:
    if last_run is None:
        return SyncStatus.NEVER_RUN
    if last_run.status == RunStatus.RUNNING:
        # A run row without a lock holder belongs to a worker that stopped.
        return SyncStatus.RUNNING if is_source_locked(db, source) else SyncStatus.INTERRUPTED
    return SyncStatus(last_run.status)


def source_status(
    db: Session, settings: Settings, definition: SourceDefinition, now: datetime
) -> SourceStatus:
    state = db.get(IngestionSourceState, definition.name)
    last_run = db.scalar(
        select(IngestionRun)
        .where(IngestionRun.source == definition.name)
        .order_by(IngestionRun.started_at.desc(), IngestionRun.id.desc())
        .limit(1)
    )
    record_count = db.scalar(
        select(func.count())
        .select_from(VulnerabilitySourceRecord)
        .where(VulnerabilitySourceRecord.source == definition.name)
    )
    interval = definition.sync_interval(settings)
    threshold = stale_after(interval)
    synced_through = state.synced_through if state else None
    return SourceStatus(
        definition=definition,
        enabled=definition.is_enabled(settings),
        status=_sync_status(db, definition.name, last_run),
        freshness=freshness(synced_through, threshold, now),
        stale_after=threshold,
        sync_interval=interval,
        synced_through=synced_through,
        last_attempt_at=state.last_attempt_at if state else None,
        last_success_at=state.last_success_at if state else None,
        last_failure_at=state.last_failure_at if state else None,
        consecutive_failures=state.consecutive_failures if state else 0,
        record_count=record_count or 0,
        last_run=last_run,
    )


def all_source_statuses(db: Session, settings: Settings, now: datetime) -> list[SourceStatus]:
    return [source_status(db, settings, definition, now) for definition in SOURCES.values()]


def recent_runs(db: Session, source: str, limit: int) -> list[IngestionRun]:
    return list(
        db.scalars(
            select(IngestionRun)
            .where(IngestionRun.source == source)
            .order_by(IngestionRun.started_at.desc(), IngestionRun.id.desc())
            .limit(limit)
        )
    )
