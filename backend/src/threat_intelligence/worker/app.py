"""Celery application.

Worker: ``celery -A threat_intelligence.worker.app worker``
Scheduler: ``celery -A threat_intelligence.worker.app beat``
"""

from typing import Any

from celery import Celery, signals

from threat_intelligence.config import Settings, get_settings
from threat_intelligence.logging_config import configure_logging


def create_celery(settings: Settings) -> Celery:
    app = Celery("threat_intelligence", include=["threat_intelligence.worker.tasks"])
    app.conf.update(
        broker_url=settings.redis_url.get_secret_value(),
        broker_connection_retry_on_startup=True,
        # Redis re-delivers unacknowledged tasks after this many seconds; must exceed
        # the longest task (time limits below) so running work is not duplicated.
        broker_transport_options={"visibility_timeout": 3600},
        # JSON only: never deserialize pickled objects from the broker.
        task_serializer="json",
        accept_content=["json"],
        result_serializer="json",
        task_ignore_result=True,
        # Acknowledge after completion so work survives a worker crash; tasks must be idempotent.
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        task_soft_time_limit=240,
        task_time_limit=300,
        timezone="UTC",
        enable_utc=True,
        worker_hijack_root_logger=False,
        beat_schedule={
            "system-heartbeat": {
                "task": "system.heartbeat",
                "schedule": float(settings.worker_heartbeat_interval_seconds),
                "options": {"expires": float(settings.worker_heartbeat_interval_seconds)},
            }
        },
    )
    return app


celery_app = create_celery(get_settings())


@signals.setup_logging.connect
def _configure_worker_logging(**_: Any) -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format)


@signals.beat_init.connect
def _send_initial_heartbeat(**_: Any) -> None:
    """Exercise scheduler -> broker -> worker at start instead of after the first interval."""
    celery_app.send_task("system.heartbeat")
