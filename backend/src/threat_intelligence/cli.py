"""Administrative command line for operators.

Running it requires access to the application's configuration and database (a shell in
the worker container, or the host with ``TI_*`` variables), which is the authorization
boundary for manual ingestion. The HTTP API deliberately has no ingestion trigger.

Usage::

    python -m threat_intelligence.cli sources            # status and freshness (JSON)
    python -m threat_intelligence.cli sync nvd           # queue a manual run on the worker
    python -m threat_intelligence.cli sync nvd --inline  # run in this process instead

Results are printed to stdout as JSON; logs go to stderr.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from threat_intelligence.config import Settings, get_settings
from threat_intelligence.db import create_db_engine, create_session_factory
from threat_intelligence.ingestion.models import RunTrigger
from threat_intelligence.ingestion.registry import (
    SOURCES,
    SourceDisabledError,
    get_source,
    run_source_sync,
)
from threat_intelligence.logging_config import configure_logging

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


def _print(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, default=str) + "\n")


def _sources(settings: Settings) -> int:
    from threat_intelligence.api.intelligence_schemas import SourceStatusRead
    from threat_intelligence.ingestion.status import all_source_statuses

    engine = create_db_engine(settings.database_url.get_secret_value())
    try:
        with create_session_factory(engine)() as db:
            statuses = all_source_statuses(db, settings, datetime.now(UTC))
            _print([SourceStatusRead.build(item).model_dump(mode="json") for item in statuses])
    finally:
        engine.dispose()
    return EXIT_OK


def _sync(settings: Settings, source: str, inline: bool) -> int:
    definition = get_source(source)
    if not definition.is_enabled(settings):
        sys.stderr.write(
            f"Source {source!r} is disabled. Enable it in the configuration "
            f"({definition.enable_variable}=true) and restart the services.\n"
        )
        return EXIT_USAGE
    if not inline:
        from threat_intelligence.worker.app import SYNC_TASK, celery_app

        result = celery_app.send_task(
            SYNC_TASK, kwargs={"source": source, "trigger": RunTrigger.MANUAL.value}
        )
        _print({"source": source, "queued": True, "task_id": result.id})
        return EXIT_OK

    engine = create_db_engine(settings.database_url.get_secret_value())
    try:
        outcome = run_source_sync(
            settings=settings,
            engine=engine,
            session_factory=create_session_factory(engine),
            source=source,
            trigger=RunTrigger.MANUAL,
        )
    except SourceDisabledError:
        return EXIT_USAGE
    finally:
        engine.dispose()
    _print(outcome.as_dict())
    return EXIT_FAILED if outcome.status == "failed" else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m threat_intelligence.cli", description="Threat Intelligence administration"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sources", help="Show intelligence source status and freshness")
    sync = commands.add_parser("sync", help="Synchronize an intelligence source now")
    sync.add_argument("source", choices=sorted(SOURCES))
    sync.add_argument(
        "--inline",
        action="store_true",
        help="Run in this process and wait, instead of queueing the task for the worker",
    )
    return parser


def main(argv: Sequence[str] | None = None, settings: Settings | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_format, stream="stderr")
    if args.command == "sources":
        return _sources(settings)
    return _sync(settings, args.source, args.inline)


if __name__ == "__main__":
    raise SystemExit(main())
