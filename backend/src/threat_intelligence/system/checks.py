"""Dependency checks for readiness and status reporting.

Failures are logged with details but reported to clients only as a generic status,
so probes never leak hostnames, credentials or driver errors.
"""

import logging
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from redis import Redis
from redis.exceptions import RedisError
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from threat_intelligence.system.migrations import current_heads, expected_heads

logger = logging.getLogger(__name__)

HEARTBEAT_KEY = "ti:worker:heartbeat"
HEARTBEAT_RETENTION = timedelta(days=1)


class CheckStatus(StrEnum):
    OK = "ok"
    UNAVAILABLE = "unavailable"
    PENDING_MIGRATIONS = "pending_migrations"


class WorkerStatus(StrEnum):
    OK = "ok"
    STALE = "stale"
    UNKNOWN = "unknown"


def check_database(engine: Engine) -> CheckStatus:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            if current_heads(connection) != expected_heads():
                return CheckStatus.PENDING_MIGRATIONS
    except SQLAlchemyError:
        logger.warning("database readiness check failed", exc_info=True)
        return CheckStatus.UNAVAILABLE
    return CheckStatus.OK


def check_redis(client: Redis) -> CheckStatus:
    try:
        client.ping()
    except RedisError:
        logger.warning("redis readiness check failed", exc_info=True)
        return CheckStatus.UNAVAILABLE
    return CheckStatus.OK


def record_worker_heartbeat(client: Redis, at: datetime | None = None) -> datetime:
    at = at or datetime.now(UTC)
    client.set(HEARTBEAT_KEY, at.isoformat(), ex=HEARTBEAT_RETENTION)
    return at


def read_worker_heartbeat(client: Redis) -> datetime | None:
    """Return the last heartbeat time, or ``None`` if unknown or unreadable."""
    try:
        raw = client.get(HEARTBEAT_KEY)
    except RedisError:
        logger.warning("could not read worker heartbeat", exc_info=True)
        return None
    if raw is None:
        return None
    try:
        value = datetime.fromisoformat(raw.decode() if isinstance(raw, bytes) else str(raw))
    except ValueError:
        logger.warning("ignoring malformed worker heartbeat value")
        return None
    return value if value.tzinfo is not None else None


def worker_status(
    last_heartbeat: datetime | None, interval: timedelta, now: datetime | None = None
) -> WorkerStatus:
    """A missing heartbeat is unknown, never healthy; three missed intervals are stale."""
    if last_heartbeat is None:
        return WorkerStatus.UNKNOWN
    now = now or datetime.now(UTC)
    return WorkerStatus.STALE if now - last_heartbeat > 3 * interval else WorkerStatus.OK
