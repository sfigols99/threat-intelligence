"""Synchronization engine: windows, incremental sync, checkpoints, recovery and locking."""

import logging
import threading
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, event, func, select
from sqlalchemy.exc import DataError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from tests.ingestion_helpers import (
    NOW,
    FakeClock,
    FakeConnector,
    FakeMonotonic,
    TransientError,
    fail_on_call,
    fixture_item,
    make_item,
)
from threat_intelligence.ingestion import storage as storage_module
from threat_intelligence.ingestion.engine import (
    SKIPPED,
    SyncOptions,
    SyncResult,
    is_source_locked,
    source_lock,
    synchronize_source,
)
from threat_intelligence.ingestion.models import (
    IngestionRun,
    IngestionSourceState,
    RunStatus,
    RunTrigger,
)
from threat_intelligence.vulnerabilities.domain import SourceVulnerability
from threat_intelligence.vulnerabilities.models import Vulnerability, VulnerabilitySourceRecord
from threat_intelligence.vulnerabilities.store import UpsertOutcome, upsert_source_vulnerability

INITIAL_WINDOW = timedelta(days=30)


def _options(**overrides: object) -> SyncOptions:
    values: dict[str, object] = {
        "trigger": RunTrigger.MANUAL,
        "initial_window": INITIAL_WINDOW,
        "budget_seconds": 3600,
    }
    values.update(overrides)
    return SyncOptions(**values)  # type: ignore[arg-type]


def _sync(
    engine: Engine,
    session_factory: sessionmaker[Session],
    connector: FakeConnector,
    clock: FakeClock | None = None,
    monotonic: FakeMonotonic | None = None,
    **options: object,
) -> SyncResult:
    return synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=connector,
        options=_options(**options),
        clock=clock or FakeClock(),
        monotonic=monotonic or FakeMonotonic(),
    )


def _state(db: Session) -> IngestionSourceState:
    db.expire_all()
    return db.get_one(IngestionSourceState, "nvd")


def _runs(db: Session) -> list[IngestionRun]:
    db.expire_all()
    return list(db.scalars(select(IngestionRun).order_by(IngestionRun.started_at)))


def _ids(db: Session) -> list[str]:
    return list(db.scalars(select(Vulnerability.canonical_id).order_by(Vulnerability.canonical_id)))


def _items(count: int, *, modified_days_ago: float = 1) -> list[dict[str, Any]]:
    return [
        make_item(f"CVE-2099-{1000 + i}", last_modified=NOW - timedelta(days=modified_days_ago))
        for i in range(count)
    ]


def test_initial_sync_uses_configured_window_and_paginates(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(records=_items(5), page_size=2)

    result = _sync(engine, session_factory, connector)

    assert result.status == RunStatus.SUCCEEDED
    assert [index for _, index in connector.calls] == [0, 2, 4]
    window = connector.calls[0][0]
    assert (window.start, window.end) == (NOW - INITIAL_WINDOW, NOW)
    assert _ids(db) == [f"CVE-2099-{1000 + i}" for i in range(5)]
    state = _state(db)
    assert state.synced_through == NOW
    assert state.checkpoint is None
    assert state.last_success_at == NOW
    (run,) = _runs(db)
    assert run.status == RunStatus.SUCCEEDED
    assert run.trigger == RunTrigger.MANUAL
    assert (run.pages_fetched, run.records_processed, run.records_created) == (3, 5, 5)
    assert (run.window_start, run.window_end) == (NOW - INITIAL_WINDOW, NOW)
    assert run.finished_at == NOW
    assert run.duration_ms is not None


def test_records_outside_the_initial_window_are_not_requested(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    old = make_item("CVE-2099-0999", last_modified=NOW - timedelta(days=45))
    connector = FakeConnector(records=[old, *_items(1)])

    _sync(engine, session_factory, connector)

    assert _ids(db) == ["CVE-2099-1000"]


def test_long_initial_window_is_split_into_source_sized_windows(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(
        records=[
            make_item("CVE-2099-2000", last_modified=NOW - timedelta(days=200)),
            make_item("CVE-2099-2001", last_modified=NOW - timedelta(days=10)),
        ]
    )

    _sync(engine, session_factory, connector, initial_window=timedelta(days=250))

    windows = [window for window, _ in connector.calls]
    assert all(w.end - w.start <= connector.max_window for w in windows)
    assert windows[0].start == NOW - timedelta(days=250)
    assert windows[-1].end == NOW
    # Consecutive windows overlap slightly, so nothing at a boundary is missed.
    assert windows[1].start == windows[0].end - connector.window_overlap
    assert _ids(db) == ["CVE-2099-2000", "CVE-2099-2001"]


def test_repeated_sync_is_idempotent_and_incremental(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    records = _items(3)
    connector = FakeConnector(records=records)
    clock = FakeClock()
    _sync(engine, session_factory, connector, clock)

    clock.advance(timedelta(hours=3))
    connector.calls.clear()
    records.append(make_item("CVE-2099-3000", last_modified=clock.now - timedelta(hours=1)))
    updated = make_item(
        "CVE-2099-1001", last_modified=clock.now - timedelta(minutes=30), description="Changed"
    )
    records[1] = updated
    result = _sync(engine, session_factory, connector, clock)

    # Incremental window: from the previous cursor (minus the overlap) to now.
    (window, _), *_ = connector.calls
    assert window.start == NOW - connector.window_overlap
    assert window.end == clock.now
    assert result.counters.created == 1
    assert result.counters.updated == 1
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 4
    assert db.scalar(select(func.count()).select_from(VulnerabilitySourceRecord)) == 4
    assert _state(db).synced_through == clock.now

    # A third run with no source changes creates and updates nothing.
    clock.advance(timedelta(hours=3))
    result = _sync(engine, session_factory, connector, clock)
    assert (result.counters.created, result.counters.updated) == (0, 0)
    assert db.scalar(select(func.count()).select_from(Vulnerability)) == 4


def test_interrupted_sync_resumes_from_checkpoint(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(records=_items(5), page_size=2)
    connector.before_fetch = fail_on_call(2, TransientError("source unavailable"))

    failed = _sync(engine, session_factory, connector)

    assert failed.status == RunStatus.FAILED
    assert failed.retryable is True
    assert len(_ids(db)) == 2
    state = _state(db)
    assert state.synced_through is None
    assert state.checkpoint is not None
    assert state.checkpoint["start_index"] == 2
    assert state.consecutive_failures == 1
    assert state.last_failure_at == NOW
    (run,) = _runs(db)
    assert (run.status, run.error_code) == (RunStatus.FAILED, "source_unavailable")
    assert run.error_message == "source unavailable"

    connector.before_fetch = None
    connector.calls.clear()
    recovered = _sync(engine, session_factory, connector)

    assert recovered.status == RunStatus.SUCCEEDED
    # Resumed at the checkpointed page, in the same window.
    assert connector.calls[0][1] == 2
    assert len(_ids(db)) == 5
    state = _state(db)
    assert (state.checkpoint, state.synced_through, state.consecutive_failures) == (None, NOW, 0)


def test_failure_keeps_previously_collected_data(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(records=_items(2))
    clock = FakeClock()
    _sync(engine, session_factory, connector, clock)
    clock.advance(timedelta(hours=3))
    connector.before_fetch = fail_on_call(1, TransientError("down"))
    connector.calls.clear()

    _sync(engine, session_factory, connector, clock)

    assert len(_ids(db)) == 2
    state = _state(db)
    assert state.synced_through == NOW
    assert state.last_success_at == NOW
    assert state.last_failure_at == clock.now


def test_unexpected_error_is_recorded_without_details(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(records=_items(1))
    connector.before_fetch = fail_on_call(1, RuntimeError("password=hunter2"))

    result = _sync(engine, session_factory, connector)

    assert result.status == RunStatus.FAILED
    assert result.retryable is False
    (run,) = _runs(db)
    assert run.error_code == "internal_error"
    assert run.error_message is not None
    assert "hunter2" not in run.error_message


def test_invalid_records_are_counted_and_do_not_block_progress(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    bad = make_item("CVE-2099-1001")
    bad["cve"]["descriptions"] = "not a list"
    connector = FakeConnector(records=[*_items(1), bad], page_size=5)

    result = _sync(engine, session_factory, connector)

    assert result.status == RunStatus.PARTIALLY_SUCCEEDED
    (run,) = _runs(db)
    assert (run.records_processed, run.records_created, run.records_failed) == (2, 1, 1)
    assert run.failure_samples == [
        {"record_id": "CVE-2099-1001", "reason": "invalid field descriptions: list_type"}
    ]
    state = _state(db)
    assert state.synced_through == NOW
    assert state.last_success_at == NOW


def test_budget_exhaustion_checkpoints_and_reports_more_work(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    monotonic = FakeMonotonic()
    connector = FakeConnector(records=_items(6), page_size=2)

    def slow_fetch(_number: int, _window: object, _start: int) -> None:
        monotonic.value += 40

    connector.before_fetch = slow_fetch

    result = _sync(engine, session_factory, connector, monotonic=monotonic, budget_seconds=60)

    assert result.status == RunStatus.SUCCEEDED
    assert result.more_work_remaining is True
    assert len(connector.calls) == 2
    (run,) = _runs(db)
    assert run.more_work_remaining is True
    assert _state(db).checkpoint is not None

    connector.calls.clear()
    continuation = _sync(engine, session_factory, connector, trigger=RunTrigger.CONTINUATION)

    assert continuation.more_work_remaining is False
    assert len(_ids(db)) == 6


def test_concurrent_run_is_skipped_while_lock_is_held(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(records=_items(1))
    with source_lock(engine, "nvd") as acquired:
        assert acquired
        assert is_source_locked(db, "nvd")

        result = _sync(engine, session_factory, connector)

    assert (result.status, result.skipped_reason) == (SKIPPED, "already_running")
    assert connector.calls == []
    assert _runs(db) == []
    assert not is_source_locked(db, "nvd")


def test_parallel_runs_execute_exactly_once(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    entered = threading.Event()
    release = threading.Event()
    connector = FakeConnector(records=_items(1))

    def block(_number: int, _window: object, _start: int) -> None:
        entered.set()
        assert release.wait(10)

    connector.before_fetch = block
    results: dict[str, SyncResult] = {}
    thread = threading.Thread(
        target=lambda: results.update(first=_sync(engine, session_factory, connector))
    )
    thread.start()
    assert entered.wait(10)

    second = _sync(engine, session_factory, FakeConnector(records=_items(1)))
    release.set()
    thread.join(10)

    assert second.skipped_reason == "already_running"
    assert results["first"].status == RunStatus.SUCCEEDED
    assert len(_runs(db)) == 1


def test_run_left_running_by_a_dead_worker_is_marked_interrupted(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    db.add(
        IngestionRun(
            source="nvd",
            trigger=RunTrigger.SCHEDULED.value,
            status=RunStatus.RUNNING.value,
            started_at=NOW - timedelta(hours=1),
        )
    )
    db.commit()

    _sync(engine, session_factory, FakeConnector(records=_items(1)))

    stale, current = _runs(db)
    assert (stale.status, stale.error_code) == (RunStatus.INTERRUPTED, "interrupted")
    assert stale.finished_at == NOW
    assert current.status == RunStatus.SUCCEEDED


def test_time_limit_marks_run_interrupted_and_keeps_checkpoint(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    class TimeLimitError(Exception):
        pass

    connector = FakeConnector(records=_items(4), page_size=2)
    connector.before_fetch = fail_on_call(2, TimeLimitError())

    result = _sync(engine, session_factory, connector, interrupt_on=(TimeLimitError,))

    assert result.status == RunStatus.INTERRUPTED
    (run,) = _runs(db)
    assert (run.status, run.error_code) == (RunStatus.INTERRUPTED, "time_limit")
    assert _state(db).checkpoint is not None


def test_malformed_checkpoint_is_ignored(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    db.add(IngestionSourceState(source="nvd", consecutive_failures=0, checkpoint={"bad": 1}))
    db.commit()

    result = _sync(engine, session_factory, FakeConnector(records=_items(1)))

    assert result.status == RunStatus.SUCCEEDED
    assert _state(db).checkpoint is None


@pytest.mark.parametrize(
    ("age", "expected_skip"),
    [(timedelta(minutes=30), True), (timedelta(hours=3), False)],
)
def test_scheduled_run_is_skipped_while_data_is_recent(
    engine: Engine,
    session_factory: sessionmaker[Session],
    db: Session,
    age: timedelta,
    expected_skip: bool,
) -> None:
    db.add(IngestionSourceState(source="nvd", consecutive_failures=0, synced_through=NOW - age))
    db.commit()
    connector = FakeConnector(records=_items(1))

    result = _sync(
        engine,
        session_factory,
        connector,
        trigger=RunTrigger.SCHEDULED,
        not_due_within=timedelta(hours=2),
    )

    assert (result.skipped_reason == "not_due") is expected_skip
    assert bool(connector.calls) is not expected_skip


def test_full_fixture_records_round_trip_through_the_engine(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    items = [fixture_item("cve_full"), fixture_item("cve_minimal"), fixture_item("cve_rejected")]
    for item in items:
        item["cve"]["lastModified"] = "2099-02-28T00:00:00.000"
    connector = FakeConnector(records=items, page_size=10)

    result = _sync(engine, session_factory, connector)

    assert result.counters.created == 3
    assert _ids(db) == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]


def test_run_emits_structured_logs_without_record_content(
    engine: Engine,
    session_factory: sessionmaker[Session],
    caplog: pytest.LogCaptureFixture,
) -> None:
    bad = make_item("CVE-2099-1001", description="SECRET-CONTENT")
    bad["cve"]["published"] = 12345
    connector = FakeConnector(records=[*_items(1), bad], page_size=5)

    with caplog.at_level(logging.INFO, logger="threat_intelligence"):
        _sync(engine, session_factory, connector)

    finished = next(r for r in caplog.records if r.getMessage() == "synchronization finished")
    assert finished.__dict__["records_created"] == 1
    assert finished.__dict__["records_failed"] == 1
    assert finished.__dict__["status"] == RunStatus.PARTIALLY_SUCCEEDED
    skipped = next(r for r in caplog.records if r.getMessage() == "skipped invalid source record")
    assert skipped.__dict__["record_id"] == "CVE-2099-1001"
    assert "SECRET-CONTENT" not in caplog.text


# --- Storage failures -------------------------------------------------------------------


def _fail_upsert(
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    *,
    record_id: str | None = None,
    times: int = 1,
) -> list[str]:
    """Make the engine's upsert raise ``error`` (for one record id, or the first calls)."""
    attempts: list[str] = []
    remaining = [times]

    def failing(db: Session, record: SourceVulnerability, fetched_at: Any) -> UpsertOutcome:
        attempts.append(record.source_record_id)
        matches = record_id is None or record.source_record_id == record_id
        if matches and remaining[0] > 0:
            remaining[0] -= 1
            raise error
        return upsert_source_vulnerability(db, record, fetched_at)

    monkeypatch.setattr(storage_module, "upsert_source_vulnerability", failing)
    return attempts


def _operational_error() -> OperationalError:
    return OperationalError("INSERT ...", {}, Exception("server closed the connection"))


def test_transient_storage_failure_keeps_checkpoint_and_recovers_after_overlap(
    engine: Engine,
    session_factory: sessionmaker[Session],
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: a transient write failure must never let the cursor pass the records."""
    connector = FakeConnector(records=_items(2), page_size=5)
    clock = FakeClock()
    attempts = _fail_upsert(monkeypatch, _operational_error(), record_id="CVE-2099-1001")

    failed = _sync(engine, session_factory, connector, clock)

    assert failed.status == RunStatus.FAILED
    assert failed.retryable is True
    assert failed.error_code == "storage_unavailable"
    assert attempts == ["CVE-2099-1000", "CVE-2099-1001"]
    # The whole page rolled back, including the record written before the failure.
    assert _ids(db) == []
    state = _state(db)
    # The cursor did not move; the window stays anchored at its first page.
    assert state.synced_through is None
    assert state.checkpoint is not None
    assert state.checkpoint["start_index"] == 0
    (run,) = _runs(db)
    assert (run.status, run.error_code) == (RunStatus.FAILED, "storage_unavailable")
    assert run.records_failed == 0
    assert run.error_message is not None
    assert "server closed" not in run.error_message

    # Well beyond the one-hour overlap: a cursor advanced by the failed run would miss both.
    clock.advance(timedelta(hours=3))
    recovered = _sync(engine, session_factory, connector, clock)

    assert recovered.status == RunStatus.SUCCEEDED
    assert recovered.counters.created == 2
    assert _ids(db) == ["CVE-2099-1000", "CVE-2099-1001"]
    assert db.scalar(select(func.count()).select_from(VulnerabilitySourceRecord)) == 2
    assert _state(db).synced_through == clock.now


def test_transient_failure_on_a_later_page_resumes_at_that_page(
    engine: Engine,
    session_factory: sessionmaker[Session],
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connector = FakeConnector(records=_items(4), page_size=2)
    _fail_upsert(monkeypatch, _operational_error(), record_id="CVE-2099-1002")

    failed = _sync(engine, session_factory, connector)

    assert failed.error_code == "storage_unavailable"
    assert _ids(db) == ["CVE-2099-1000", "CVE-2099-1001"]
    checkpoint = _state(db).checkpoint
    assert checkpoint is not None
    assert checkpoint["start_index"] == 2

    connector.calls.clear()
    recovered = _sync(engine, session_factory, connector)

    assert recovered.status == RunStatus.SUCCEEDED
    assert connector.calls[0][1] == 2
    assert len(_ids(db)) == 4


def test_permanent_data_error_skips_only_that_record(
    engine: Engine,
    session_factory: sessionmaker[Session],
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = DataError("INSERT ...", {}, Exception("value too long for type"))
    _fail_upsert(monkeypatch, error, record_id="CVE-2099-1001")

    result = _sync(engine, session_factory, FakeConnector(records=_items(3), page_size=5))

    assert result.status == RunStatus.PARTIALLY_SUCCEEDED
    assert result.retryable is False
    assert _ids(db) == ["CVE-2099-1000", "CVE-2099-1002"]
    (run,) = _runs(db)
    assert (run.records_created, run.records_failed) == (2, 1)
    assert run.failure_samples == [
        {"record_id": "CVE-2099-1001", "reason": "storage error: DataError"}
    ]
    # A permanent error must not block progress.
    assert _state(db).synced_through == NOW


def test_storage_failure_logs_no_statement_details(
    engine: Engine,
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    error = OperationalError("INSERT secret-statement", {"p": "SECRET-PARAM"}, Exception("x"))
    _fail_upsert(monkeypatch, error)

    with caplog.at_level(logging.INFO, logger="threat_intelligence"):
        _sync(engine, session_factory, FakeConnector(records=_items(1)))

    failure = next(
        r for r in caplog.records if r.getMessage() == "storage failed during synchronization"
    )
    assert failure.__dict__["error_type"] == "OperationalError"
    assert "SECRET-PARAM" not in caplog.text
    assert "secret-statement" not in caplog.text


def _fail_page_commit(session_factory: sessionmaker[Session], page_number: int) -> None:
    """Make the commit of the given page (1-based) fail, after its writes were flushed.

    Page commits are the only ones that change a running run's counters; the run's own
    start and finish commits are not counted.
    """
    page_commits = [0]

    @event.listens_for(session_factory, "before_commit")
    def fail(session: Session) -> None:
        if any(
            isinstance(obj, IngestionRun) and obj.status == RunStatus.RUNNING
            for obj in session.dirty
        ):
            page_commits[0] += 1
            if page_commits[0] == page_number:
                raise OperationalError("COMMIT", {}, Exception("connection lost during commit"))


def test_run_counts_only_committed_writes(
    engine: Engine,
    session_factory: sessionmaker[Session],
    db: Session,
) -> None:
    """Regression: a failed page commit must not be counted in the run's totals."""
    connector = FakeConnector(records=_items(4), page_size=2)
    _fail_page_commit(session_factory, page_number=2)

    result = _sync(engine, session_factory, connector)

    assert (result.status, result.error_code) == (RunStatus.FAILED, "storage_unavailable")
    durable = db.scalar(select(func.count()).select_from(VulnerabilitySourceRecord))
    assert durable == 2
    (run,) = _runs(db)
    assert (run.pages_fetched, run.records_processed) == (1, 2)
    assert (run.records_created, run.records_updated) == (durable, 0)
    assert (result.counters.pages, result.counters.created) == (1, 2)
    checkpoint = _state(db).checkpoint
    assert checkpoint is not None
    assert checkpoint["start_index"] == 2


def test_updates_are_counted_only_when_committed(
    engine: Engine,
    session_factory: sessionmaker[Session],
    db: Session,
) -> None:
    records = _items(2)
    clock = FakeClock()
    connector = FakeConnector(records=records, page_size=1)
    _sync(engine, session_factory, connector, clock)
    clock.advance(timedelta(hours=3))
    for index in range(2):
        records[index] = make_item(
            f"CVE-2099-{1000 + index}",
            last_modified=clock.now - timedelta(minutes=30),
            description="Changed",
        )
    _fail_page_commit(session_factory, page_number=2)

    result = _sync(engine, session_factory, connector, clock)

    assert result.error_code == "storage_unavailable"
    _, second = _runs(db)
    rows = db.execute(select(Vulnerability.canonical_id, Vulnerability.description)).all()
    descriptions = dict(rows)
    assert descriptions == {
        "CVE-2099-1000": "Changed",
        "CVE-2099-1001": "Synthetic test vulnerability.",
    }
    assert (second.records_created, second.records_updated) == (0, 1)


# --- Second review: window anchoring and authoritative statistics ------------------------


@pytest.mark.parametrize("failure", ["source", "storage"])
def test_failed_first_page_keeps_the_initial_window(
    engine: Engine,
    session_factory: sessionmaker[Session],
    db: Session,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    """Regression: a retried first sync must cover the window of the first attempt.

    Records at the start of the initial window (29.99 days old) fell out of the window
    when a retry recomputed it from a later clock, and the retry then reported success.
    """
    edge = NOW - INITIAL_WINDOW + timedelta(minutes=15)
    records = [make_item(f"CVE-2099-{8000 + i}", last_modified=edge) for i in range(2)]
    connector = FakeConnector(records=records, page_size=5)
    clock = FakeClock()
    if failure == "source":
        connector.before_fetch = fail_on_call(1, TransientError("source unavailable"))
    else:
        _fail_upsert(monkeypatch, _operational_error())

    failed = _sync(engine, session_factory, connector, clock)

    assert failed.status == RunStatus.FAILED
    assert failed.retryable is True
    assert _ids(db) == []
    # The window was anchored before its first page was requested.
    assert _state(db).checkpoint == {
        "window_start": (NOW - INITIAL_WINDOW).isoformat(),
        "window_end": NOW.isoformat(),
        "start_index": 0,
    }

    clock.advance(timedelta(hours=3))
    connector.before_fetch = None
    connector.calls.clear()
    recovered = _sync(engine, session_factory, connector, clock)

    assert recovered.status == RunStatus.SUCCEEDED
    window, start_index = connector.calls[0]
    assert (window.start, window.end, start_index) == (NOW - INITIAL_WINDOW, NOW, 0)
    assert _ids(db) == ["CVE-2099-8000", "CVE-2099-8001"]
    assert recovered.counters.created == 2
    # After the anchored window, the run continues to the present.
    assert connector.calls[-1][0].end == clock.now
    assert _state(db).synced_through == clock.now


def test_fresh_windows_are_anchored_before_fetching(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(records=_items(1))
    seen: list[dict[str, Any] | None] = []

    def capture(_number: int, _window: object, _start: int) -> None:
        with session_factory() as other:
            seen.append(other.get_one(IngestionSourceState, "nvd").checkpoint)

    connector.before_fetch = capture

    _sync(engine, session_factory, connector)

    assert seen == [
        {
            "window_start": (NOW - INITIAL_WINDOW).isoformat(),
            "window_end": NOW.isoformat(),
            "start_index": 0,
        }
    ]
    assert _state(db).checkpoint is None


def _lose_page_commit_acknowledgement(
    session_factory: sessionmaker[Session], page_number: int
) -> None:
    """The given page (1-based) commits in PostgreSQL, then the process gets an error."""
    page_commits = [0]

    @event.listens_for(session_factory, "before_commit")
    def mark(session: Session) -> None:
        session.info["page_commit"] = any(
            isinstance(obj, IngestionRun) and obj.status == RunStatus.RUNNING
            for obj in session.dirty
        )

    @event.listens_for(session_factory, "after_commit")
    def lose(session: Session) -> None:
        if session.info.pop("page_commit", False):
            page_commits[0] += 1
            if page_commits[0] == page_number:
                raise OperationalError("COMMIT", {}, Exception("connection lost after commit"))


def test_lost_commit_acknowledgement_keeps_the_persisted_statistics(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    """Regression: finalization must not overwrite durable counts with stale ones."""
    connector = FakeConnector(records=_items(2), page_size=5)
    _lose_page_commit_acknowledgement(session_factory, page_number=1)

    result = _sync(engine, session_factory, connector)

    assert (result.status, result.error_code) == (RunStatus.FAILED, "storage_unavailable")
    durable = db.scalar(select(func.count()).select_from(VulnerabilitySourceRecord))
    assert durable == 2
    assert _state(db).synced_through == NOW
    (run,) = _runs(db)
    assert (run.pages_fetched, run.records_processed, run.records_created) == (1, 2, durable)
    # The returned and logged statistics are the persisted ones.
    assert (result.counters.pages, result.counters.created) == (1, 2)


def test_statistics_after_a_lost_acknowledgement_continue_from_persisted_totals(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    connector = FakeConnector(records=_items(4), page_size=2)
    _lose_page_commit_acknowledgement(session_factory, page_number=1)
    _sync(engine, session_factory, connector)

    connector.calls.clear()
    resumed = _sync(engine, session_factory, connector)

    assert resumed.status == RunStatus.SUCCEEDED
    assert connector.calls[0][1] == 2
    first, second = _runs(db)
    assert first.records_created == 2
    assert second.records_created == 2
    assert db.scalar(select(func.count()).select_from(VulnerabilitySourceRecord)) == 4


def test_partial_status_is_derived_from_persisted_failures(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    bad = make_item("CVE-2099-1001")
    bad["cve"]["descriptions"] = "not a list"

    result = _sync(engine, session_factory, FakeConnector(records=[*_items(1), bad], page_size=5))

    (run,) = _runs(db)
    assert result.status == run.status == RunStatus.PARTIALLY_SUCCEEDED
    assert run.records_failed == result.counters.failed == 1
