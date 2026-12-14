"""Configured intelligence sources and how to run them."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from threat_intelligence.config import Settings
from threat_intelligence.ingestion.connector import SourceConnector
from threat_intelligence.ingestion.engine import SyncOptions, SyncResult, synchronize_source
from threat_intelligence.ingestion.models import RunTrigger
from threat_intelligence.ingestion.sources import nvd

# A scheduled run is skipped while the data is younger than this share of the interval,
# so that scheduler restarts do not cause extra requests to the source.
NOT_DUE_FRACTION = 0.9


@dataclass(frozen=True, slots=True)
class SourceDefinition:
    name: str
    display_name: str
    attribution: str
    terms_url: str
    is_enabled: Callable[[Settings], bool]
    sync_interval: Callable[[Settings], timedelta]
    initial_window: Callable[[Settings], timedelta]
    create_connector: Callable[[Settings], SourceConnector]


SOURCES: Mapping[str, SourceDefinition] = {
    nvd.SOURCE_NAME: SourceDefinition(
        name=nvd.SOURCE_NAME,
        display_name=nvd.DISPLAY_NAME,
        attribution=nvd.ATTRIBUTION,
        terms_url=nvd.TERMS_URL,
        is_enabled=lambda settings: settings.nvd_enabled,
        sync_interval=lambda settings: timedelta(minutes=settings.nvd_sync_interval_minutes),
        initial_window=lambda settings: timedelta(days=settings.nvd_initial_sync_days),
        create_connector=lambda settings: nvd.create_nvd_connector(settings),
    ),
}


class UnknownSourceError(ValueError):
    pass


class SourceDisabledError(RuntimeError):
    pass


def get_source(name: str) -> SourceDefinition:
    try:
        return SOURCES[name]
    except KeyError:
        raise UnknownSourceError(f"unknown source {name!r}") from None


def enabled_sources(settings: Settings) -> list[SourceDefinition]:
    return [source for source in SOURCES.values() if source.is_enabled(settings)]


def run_source_sync(
    *,
    settings: Settings,
    engine: Engine,
    session_factory: sessionmaker[Session],
    source: str,
    trigger: RunTrigger,
    task_id: str | None = None,
    interrupt_on: tuple[type[BaseException], ...] = (),
    connector_factory: Callable[[Settings], SourceConnector] | None = None,
) -> SyncResult:
    """Run one synchronization of an enabled source (scheduled, manual or continuation)."""
    definition = get_source(source)
    if not definition.is_enabled(settings):
        raise SourceDisabledError(f"source {source!r} is disabled")
    connector = (connector_factory or definition.create_connector)(settings)
    try:
        return synchronize_source(
            engine=engine,
            session_factory=session_factory,
            connector=connector,
            options=SyncOptions(
                trigger=trigger,
                initial_window=definition.initial_window(settings),
                budget_seconds=settings.ingestion_run_budget_seconds,
                not_due_within=definition.sync_interval(settings) * NOT_DUE_FRACTION
                if trigger == RunTrigger.SCHEDULED
                else None,
                task_id=task_id,
                interrupt_on=interrupt_on,
            ),
        )
    finally:
        connector.close()
