"""Background tasks. Tasks must be idempotent because delivery is at-least-once."""

import logging
from functools import cache

from redis import Redis

from threat_intelligence.config import get_settings
from threat_intelligence.system.checks import record_worker_heartbeat
from threat_intelligence.worker.app import celery_app

logger = logging.getLogger(__name__)


@cache
def _redis() -> Redis:
    return Redis.from_url(
        get_settings().redis_url.get_secret_value(), socket_connect_timeout=2, socket_timeout=2
    )


@celery_app.task(name="system.heartbeat")
def heartbeat() -> str:
    """Record that the scheduler and a worker are processing tasks."""
    at = record_worker_heartbeat(_redis())
    logger.info("worker heartbeat recorded")
    return at.isoformat()
