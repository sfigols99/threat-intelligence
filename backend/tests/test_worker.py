"""Celery configuration and background tasks."""

from datetime import UTC, datetime

from redis import Redis

from threat_intelligence.system.checks import read_worker_heartbeat
from threat_intelligence.worker.app import celery_app
from threat_intelligence.worker.tasks import heartbeat


def test_celery_only_accepts_json() -> None:
    conf = celery_app.conf

    assert conf.accept_content == ["json"]
    assert conf.task_serializer == "json"
    assert conf.result_serializer == "json"


def test_celery_delivery_guarantees() -> None:
    conf = celery_app.conf

    assert conf.task_acks_late is True
    assert conf.task_reject_on_worker_lost is True
    assert conf.worker_prefetch_multiplier == 1
    assert conf.task_time_limit is not None
    assert conf.broker_transport_options["visibility_timeout"] > conf.task_time_limit


def test_heartbeat_is_scheduled() -> None:
    schedule = celery_app.conf.beat_schedule

    assert schedule["system-heartbeat"]["task"] == "system.heartbeat"
    assert schedule["system-heartbeat"]["task"] in celery_app.tasks


def test_heartbeat_task_records_timestamp(redis_client: Redis) -> None:
    before = datetime.now(UTC)

    result = heartbeat.apply().get()

    recorded = read_worker_heartbeat(redis_client)
    assert recorded is not None
    assert recorded >= before
    assert datetime.fromisoformat(result) == recorded
    assert 0 < redis_client.ttl("ti:worker:heartbeat") <= 86400
