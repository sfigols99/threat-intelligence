"""Administrative CLI: the authorized way to trigger ingestion manually."""

import dataclasses
import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from tests.helpers import make_settings
from tests.ingestion_helpers import FakeConnector, make_item
from threat_intelligence import cli
from threat_intelligence.ingestion import registry
from threat_intelligence.ingestion.models import IngestionRun
from threat_intelligence.worker.app import SYNC_TASK, celery_app


@pytest.fixture
def connector(monkeypatch: pytest.MonkeyPatch, engine: Engine) -> FakeConnector:
    modified = datetime.now(UTC) - timedelta(minutes=10)
    fake = FakeConnector(
        records=[
            make_item("CVE-2099-5000", last_modified=modified),
            make_item("CVE-2099-5001", last_modified=modified),
        ]
    )
    definition = dataclasses.replace(registry.SOURCES["nvd"], create_connector=lambda _: fake)
    monkeypatch.setitem(registry.SOURCES, "nvd", definition)
    return fake


def _runs(db: Session) -> list[IngestionRun]:
    db.expire_all()
    return list(db.scalars(select(IngestionRun)))


def test_cli_inline_sync(
    connector: FakeConnector, capsys: pytest.CaptureFixture[str], db: Session
) -> None:
    code = cli.main(["sync", "nvd", "--inline"], settings=make_settings(nvd_enabled=True))

    output = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_OK
    assert (output["status"], output["created"]) == ("succeeded", 2)
    assert _runs(db)[0].trigger == "manual"


def test_cli_queues_manual_sync(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], engine: Engine
) -> None:
    sent: list[tuple[str, dict[str, str]]] = []

    class _Result:
        id = "task-123"

    def fake_send(name: str, kwargs: dict[str, str]) -> _Result:
        sent.append((name, kwargs))
        return _Result()

    monkeypatch.setattr(celery_app, "send_task", fake_send)

    code = cli.main(["sync", "nvd"], settings=make_settings(nvd_enabled=True))

    assert code == cli.EXIT_OK
    assert sent == [(SYNC_TASK, {"source": "nvd", "trigger": "manual"})]
    assert json.loads(capsys.readouterr().out) == {
        "source": "nvd",
        "queued": True,
        "task_id": "task-123",
    }


def test_cli_refuses_disabled_source(capsys: pytest.CaptureFixture[str], db: Session) -> None:
    code = cli.main(["sync", "nvd", "--inline"], settings=make_settings(nvd_enabled=False))

    assert code == cli.EXIT_USAGE
    assert "TI_NVD_ENABLED=true" in capsys.readouterr().err
    assert _runs(db) == []


def test_cli_names_the_setting_that_enables_a_source(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = cli.main(["sync", "cisa_kev", "--inline"], settings=make_settings(kev_enabled=False))

    assert code == cli.EXIT_USAGE
    assert "TI_KEV_ENABLED=true" in capsys.readouterr().err


def test_cli_rejects_unknown_source() -> None:
    with pytest.raises(SystemExit) as error:
        cli.main(["sync", "../../etc"], settings=make_settings())

    assert error.value.code == 2


def test_cli_reports_source_status(capsys: pytest.CaptureFixture[str], db: Session) -> None:
    code = cli.main(["sources"], settings=make_settings())

    statuses = json.loads(capsys.readouterr().out)
    (status,) = [item for item in statuses if item["source"] == "nvd"]
    assert {item["source"] for item in statuses} >= {"nvd", "cisa_kev", "epss"}
    assert code == cli.EXIT_OK
    assert (status["source"], status["status"], status["freshness"]) == (
        "nvd",
        "never_run",
        "unknown",
    )
