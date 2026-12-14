"""Scheduled ingestion, bounded task retries and continuations."""

import dataclasses
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from tests.helpers import make_settings
from tests.ingestion_helpers import FakeConnector, TransientError, fail_on_call, make_item
from threat_intelligence.config import Settings
from threat_intelligence.ingestion import registry
from threat_intelligence.ingestion.engine import SyncResult
from threat_intelligence.ingestion.models import IngestionRun, RunStatus
from threat_intelligence.vulnerabilities.models import Vulnerability
from threat_intelligence.worker import tasks
from threat_intelligence.worker.app import SYNC_TASK, beat_schedule, celery_app


@pytest.fixture
def connector(monkeypatch: pytest.MonkeyPatch, engine: Engine) -> FakeConnector:
    """Route the NVD source to a fake connector and enable it for the worker.

    Tasks use the real clock, so records are modified relative to the current time, and
    recently enough to fall inside the overlap that incremental runs re-read.
    """
    modified = datetime.now(UTC) - timedelta(minutes=10)
    fake = FakeConnector(
        records=[
            make_item("CVE-2099-5000", last_modified=modified),
            make_item("CVE-2099-5001", last_modified=modified),
        ]
    )
    definition = dataclasses.replace(registry.SOURCES["nvd"], create_connector=lambda _: fake)
    monkeypatch.setitem(registry.SOURCES, "nvd", definition)
    monkeypatch.setattr(tasks, "get_settings", lambda: make_settings(nvd_enabled=True))
    return fake


@pytest.fixture
def enqueued(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(tasks.sync_source, "apply_async", lambda **options: calls.append(options))
    return calls


def _runs(db: Session) -> list[IngestionRun]:
    db.expire_all()
    return list(db.scalars(select(IngestionRun).order_by(IngestionRun.started_at)))


def test_ingestion_is_scheduled_only_when_enabled() -> None:
    assert "ingestion-nvd" not in beat_schedule(make_settings())

    entry = beat_schedule(make_settings(nvd_enabled=True, nvd_sync_interval_minutes=180))[
        "ingestion-nvd"
    ]

    assert entry["task"] == SYNC_TASK
    assert entry["schedule"] == 180 * 60
    assert entry["kwargs"] == {"source": "nvd", "trigger": "scheduled"}
    assert entry["options"]["expires"] == 180 * 60
    assert SYNC_TASK in celery_app.tasks


def test_sync_interval_cannot_be_shorter_than_two_hours() -> None:
    with pytest.raises(ValueError, match="greater than or equal to 120"):
        make_settings(nvd_sync_interval_minutes=60)


def test_task_time_limits_stay_below_broker_redelivery() -> None:
    task = celery_app.tasks[SYNC_TASK]
    visibility_timeout = celery_app.conf.broker_transport_options["visibility_timeout"]

    assert task.time_limit is not None
    assert task.soft_time_limit is not None
    assert task.soft_time_limit < task.time_limit < visibility_timeout
    # The engine's maximum budget ends runs before the soft limit.
    assert Settings.model_fields["ingestion_run_budget_seconds"].metadata[1].le < (
        task.soft_time_limit
    )


def test_task_runs_sync_and_records_trigger(
    connector: FakeConnector, enqueued: list[dict[str, Any]], db: Session
) -> None:
    result = tasks.sync_source.apply(kwargs={"source": "nvd", "trigger": "manual"}).get()

    assert result["status"] == RunStatus.SUCCEEDED
    assert result["created"] == 2
    (run,) = _runs(db)
    assert run.trigger == "manual"
    assert run.task_id is not None
    assert connector.closed is True
    assert enqueued == []


def test_task_is_idempotent(
    connector: FakeConnector, enqueued: list[dict[str, Any]], db: Session
) -> None:
    tasks.sync_source.apply(kwargs={"source": "nvd", "trigger": "manual"}).get()
    second = tasks.sync_source.apply(kwargs={"source": "nvd", "trigger": "manual"}).get()

    # The incremental run re-reads the overlap window; identical records change nothing.
    assert (second["created"], second["updated"], second["unchanged"]) == (0, 0, 2)
    assert len(list(db.scalars(select(Vulnerability)))) == 2


def test_transient_failure_is_retried_a_bounded_number_of_times(
    connector: FakeConnector, enqueued: list[dict[str, Any]], db: Session
) -> None:
    def always_fail(_number: int, _window: object, _start: int) -> None:
        raise TransientError("source unavailable")

    connector.before_fetch = always_fail

    result = tasks.sync_source.apply(kwargs={"source": "nvd", "trigger": "scheduled"}).get()

    assert result["status"] == RunStatus.FAILED
    runs = _runs(db)
    assert [run.trigger for run in runs] == ["scheduled", "retry", "retry"]
    assert len(runs) == 1 + tasks.INGESTION_MAX_RETRIES
    assert all(run.status == RunStatus.FAILED for run in runs)


def test_retry_recovers_after_transient_failure(
    connector: FakeConnector, enqueued: list[dict[str, Any]], db: Session
) -> None:
    connector.before_fetch = fail_on_call(1, TransientError("source unavailable"))

    result = tasks.sync_source.apply(kwargs={"source": "nvd", "trigger": "scheduled"}).get()

    assert result["status"] == RunStatus.SUCCEEDED
    assert [run.status for run in _runs(db)] == [RunStatus.FAILED, RunStatus.SUCCEEDED]


def test_non_retryable_failure_is_not_retried(
    connector: FakeConnector, enqueued: list[dict[str, Any]], db: Session
) -> None:
    connector.before_fetch = fail_on_call(1, RuntimeError("bug"))

    result = tasks.sync_source.apply(kwargs={"source": "nvd", "trigger": "scheduled"}).get()

    assert result["status"] == RunStatus.FAILED
    assert len(_runs(db)) == 1


def test_remaining_work_is_continued_in_a_follow_up_task(
    connector: FakeConnector,
    enqueued: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Budget exhaustion itself is covered by the engine tests.
    partial = SyncResult(source="nvd", status=RunStatus.SUCCEEDED, more_work_remaining=True)
    monkeypatch.setattr(tasks, "run_source_sync", lambda **_: partial)

    result = tasks.sync_source.apply(kwargs={"source": "nvd", "trigger": "manual"}).get()

    assert result["more_work_remaining"] is True
    assert enqueued == [
        {
            "kwargs": {"source": "nvd", "trigger": "continuation"},
            "countdown": tasks.CONTINUATION_DELAY_SECONDS,
        }
    ]


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"source": "unknown-source"}, "rejected"),
        ({"source": "nvd", "trigger": "invalid"}, "rejected"),
    ],
)
def test_invalid_task_arguments_are_rejected(
    connector: FakeConnector, kwargs: dict[str, str], expected: str, db: Session
) -> None:
    result = tasks.sync_source.apply(kwargs=kwargs).get()

    assert result["status"] == expected
    assert _runs(db) == []


def test_disabled_source_is_not_synchronized(monkeypatch: pytest.MonkeyPatch, db: Session) -> None:
    monkeypatch.setattr(tasks, "get_settings", lambda: make_settings(nvd_enabled=False))

    result = tasks.sync_source.apply(kwargs={"source": "nvd"}).get()

    assert result == {"source": "nvd", "status": "skipped", "skipped_reason": "disabled"}
    assert _runs(db) == []
