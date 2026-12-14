"""Persistent ingestion state: one state row per source and one row per synchronization run."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import CheckConstraint, Index, Integer, String, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from threat_intelligence.db import Base


class RunTrigger(StrEnum):
    SCHEDULED = "scheduled"
    MANUAL = "manual"
    CONTINUATION = "continuation"
    RETRY = "retry"


class RunStatus(StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    # Completed, but some records could not be normalized or stored.
    PARTIALLY_SUCCEEDED = "partially_succeeded"
    FAILED = "failed"
    # The process stopped before finishing (crash, time limit); the checkpoint is kept.
    INTERRUPTED = "interrupted"


def _values(enum: type[StrEnum]) -> str:
    return "(" + ", ".join(f"'{member.value}'" for member in enum) + ")"


class IngestionSourceState(Base):
    """Synchronization cursor, checkpoint and outcome timestamps for one source."""

    __tablename__ = "ingestion_source_states"
    __table_args__ = (
        CheckConstraint("consecutive_failures >= 0", name="consecutive_failures_non_negative"),
    )

    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    # Source data is complete up to this source-side modification time.
    synced_through: Mapped[datetime | None]
    # Position inside an unfinished window: {"window_start", "window_end", "start_index"}.
    checkpoint: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    last_attempt_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_failure_at: Mapped[datetime | None]
    consecutive_failures: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"
    __table_args__ = (
        CheckConstraint(f"trigger IN {_values(RunTrigger)}", name="trigger"),
        CheckConstraint(f"status IN {_values(RunStatus)}", name="status"),
        CheckConstraint(
            "records_processed >= 0 AND records_created >= 0 AND records_updated >= 0"
            " AND records_unchanged >= 0 AND records_failed >= 0 AND pages_fetched >= 0",
            name="counters_non_negative",
        ),
        CheckConstraint("(status = 'running') = (finished_at IS NULL)", name="finished_at"),
        # At most one running run per source (the advisory lock is the primary guard).
        Index(
            "uq_ingestion_runs_running_source",
            "source",
            unique=True,
            postgresql_where=text("status = 'running'"),
        ),
        Index("ix_ingestion_runs_source_started_at", "source", "started_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(32))
    trigger: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(24))
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime | None]
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    # Range of source modification times covered by this run.
    window_start: Mapped[datetime | None]
    window_end: Mapped[datetime | None]
    pages_fetched: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    records_processed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    records_created: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    records_updated: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    records_unchanged: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    records_failed: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    more_work_remaining: Mapped[bool] = mapped_column(server_default=text("false"))
    # Sanitized, application-generated text only; never response bodies or credentials.
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(String(500))
    # Bounded sample of records that failed: [{"record_id": ..., "reason": ...}].
    failure_samples: Mapped[list[dict[str, str]] | None] = mapped_column(JSONB)
    task_id: Mapped[str | None] = mapped_column(String(155))
