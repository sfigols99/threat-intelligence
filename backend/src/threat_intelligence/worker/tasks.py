"""Background tasks. Tasks must be idempotent because delivery is at-least-once."""

import logging
from functools import cache
from typing import Any

from celery import Task
from celery.exceptions import SoftTimeLimitExceeded
from redis import Redis
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from threat_intelligence.config import get_settings
from threat_intelligence.db import create_db_engine, create_session_factory
from threat_intelligence.ingestion.engine import SyncResult
from threat_intelligence.ingestion.models import RunStatus, RunTrigger
from threat_intelligence.ingestion.registry import (
    SourceDisabledError,
    UnknownSourceError,
    run_source_sync,
)
from threat_intelligence.system.checks import record_worker_heartbeat
from threat_intelligence.worker.app import SYNC_TASK, celery_app

logger = logging.getLogger(__name__)

# Below the broker visibility timeout (3600 s), so a running sync is never redelivered.
# The engine's own budget (TI_INGESTION_RUN_BUDGET_SECONDS, at most 2400 s) ends runs
# well before the soft limit; the limits only catch a stuck request.
INGESTION_SOFT_TIME_LIMIT = 3300
INGESTION_TIME_LIMIT = 3420
# Retries for a source that stays unavailable after the client's own request retries.
INGESTION_MAX_RETRIES = 2
INGESTION_RETRY_DELAY_SECONDS = 300
CONTINUATION_DELAY_SECONDS = 10


@cache
def _redis() -> Redis:
    return Redis.from_url(
        get_settings().redis_url.get_secret_value(), socket_connect_timeout=2, socket_timeout=2
    )


@cache
def _database() -> tuple[Engine, sessionmaker[Session]]:
    engine = create_db_engine(get_settings().database_url.get_secret_value())
    return engine, create_session_factory(engine)


@celery_app.task(name="system.heartbeat")
def heartbeat() -> str:
    """Record that the scheduler and a worker are processing tasks."""
    at = record_worker_heartbeat(_redis())
    logger.info("worker heartbeat recorded")
    return at.isoformat()


@celery_app.task(
    name=SYNC_TASK,
    bind=True,
    max_retries=INGESTION_MAX_RETRIES,
    soft_time_limit=INGESTION_SOFT_TIME_LIMIT,
    time_limit=INGESTION_TIME_LIMIT,
)
def sync_source(task: Task[Any, Any], source: str, trigger: str = "scheduled") -> dict[str, Any]:
    """Synchronize one source. Safe to run concurrently or repeatedly (lock + checkpoints)."""
    try:
        run_trigger = RunTrigger(trigger)
    except ValueError:
        logger.warning("rejected synchronization task with an invalid trigger")
        return {"source": source, "status": "rejected"}
    engine, session_factory = _database()
    try:
        result = run_source_sync(
            settings=get_settings(),
            engine=engine,
            session_factory=session_factory,
            source=source,
            trigger=run_trigger,
            task_id=task.request.id,
            interrupt_on=(SoftTimeLimitExceeded,),
        )
    except UnknownSourceError:
        logger.warning("rejected synchronization task for an unknown source")
        return {"source": source, "status": "rejected"}
    except SourceDisabledError:
        logger.info("source is disabled; synchronization skipped", extra={"source": source})
        return {"source": source, "status": "skipped", "skipped_reason": "disabled"}

    _schedule_follow_up(task, result)
    return result.as_dict()


def _schedule_follow_up(task: Task[Any, Any], result: SyncResult) -> None:
    if result.status == RunStatus.FAILED and result.retryable:
        if task.request.retries < INGESTION_MAX_RETRIES:
            countdown = INGESTION_RETRY_DELAY_SECONDS * 2**task.request.retries
            logger.info(
                "retrying synchronization later",
                extra={"source": result.source, "retry_in_seconds": countdown},
            )
            raise task.retry(
                kwargs={"source": result.source, "trigger": RunTrigger.RETRY.value},
                countdown=countdown,
            )
        logger.warning(
            "synchronization retries exhausted; waiting for the next schedule",
            extra={"source": result.source},
        )
    elif result.more_work_remaining:
        sync_source.apply_async(
            kwargs={"source": result.source, "trigger": RunTrigger.CONTINUATION.value},
            countdown=CONTINUATION_DELAY_SECONDS,
        )
