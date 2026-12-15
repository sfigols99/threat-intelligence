"""Configured intelligence sources and how to run them."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from typing import Any

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from threat_intelligence.config import Settings
from threat_intelligence.exploitation.models import EpssScore, KevEntry
from threat_intelligence.ingestion.connector import SourceConnector
from threat_intelligence.ingestion.engine import SyncOptions, SyncResult, synchronize_source
from threat_intelligence.ingestion.models import RunTrigger
from threat_intelligence.ingestion.sources import epss, kev, nvd
from threat_intelligence.ingestion.storage import (
    PageStore,
    store_epss_page,
    store_kev_page,
    store_vulnerability_page,
)
from threat_intelligence.vulnerabilities.models import VulnerabilitySourceRecord

# A scheduled run is skipped while the data is younger than this share of the interval,
# so that scheduler restarts do not cause extra requests to the source.
NOT_DUE_FRACTION = 0.9


class SourceKind(StrEnum):
    # Contributes vulnerability records to the catalog.
    VULNERABILITIES = "vulnerabilities"
    # Adds evidence to catalog records (exploitation, prediction scores).
    ENRICHMENT = "enrichment"
    # Publishes news, advisories and announcements for the intelligence feed.
    FEED = "feed"


@dataclass(frozen=True, slots=True)
class ConnectorContext:
    """What a connector may use when it is created for one run."""

    settings: Settings
    session_factory: sessionmaker[Session]


@dataclass(frozen=True, slots=True)
class SourceDefinition:
    name: str
    display_name: str
    kind: SourceKind
    description: str
    attribution: str
    terms_url: str
    # Environment variable that enables the source (documentation and operator hints).
    enable_variable: str
    is_enabled: Callable[[Settings], bool]
    sync_interval: Callable[[Settings], timedelta]
    initial_window: Callable[[Settings], timedelta]
    create_connector: Callable[[ConnectorContext], SourceConnector[Any]]
    store_page: PageStore[Any]
    count_records: Callable[[Session], int]


def _count_source_records(source: str) -> Callable[[Session], int]:
    def count(db: Session) -> int:
        return (
            db.scalar(
                select(func.count())
                .select_from(VulnerabilitySourceRecord)
                .where(VulnerabilitySourceRecord.source == source)
            )
            or 0
        )

    return count


def _definitions() -> dict[str, SourceDefinition]:
    definitions = [
        SourceDefinition(
            name=nvd.SOURCE_NAME,
            display_name=nvd.DISPLAY_NAME,
            kind=SourceKind.VULNERABILITIES,
            description="CVE records with descriptions, CVSS assessments, CWE, CPE "
            "applicability and references.",
            attribution=nvd.ATTRIBUTION,
            terms_url=nvd.TERMS_URL,
            enable_variable="TI_NVD_ENABLED",
            is_enabled=lambda settings: settings.nvd_enabled,
            sync_interval=lambda settings: timedelta(minutes=settings.nvd_sync_interval_minutes),
            initial_window=lambda settings: timedelta(days=settings.nvd_initial_sync_days),
            create_connector=lambda context: nvd.create_nvd_connector(context.settings),
            store_page=store_vulnerability_page,
            count_records=_count_source_records(nvd.SOURCE_NAME),
        ),
    ]
    definitions += [
        SourceDefinition(
            name=kev.SOURCE_NAME,
            display_name=kev.DISPLAY_NAME,
            kind=SourceKind.ENRICHMENT,
            description="Vulnerabilities with confirmed exploitation in the wild, with CISA's "
            "required action and due date.",
            attribution=kev.ATTRIBUTION,
            terms_url=kev.TERMS_URL,
            enable_variable="TI_KEV_ENABLED",
            is_enabled=lambda settings: settings.kev_enabled,
            sync_interval=lambda settings: timedelta(minutes=settings.kev_sync_interval_minutes),
            initial_window=lambda _settings: kev.INITIAL_WINDOW,
            create_connector=lambda context: kev.create_kev_connector(context.settings),
            store_page=store_kev_page,
            count_records=_count_active_kev_entries,
        ),
        SourceDefinition(
            name=epss.SOURCE_NAME,
            display_name=epss.DISPLAY_NAME,
            kind=SourceKind.ENRICHMENT,
            description="Daily probability that a CVE in the catalog will be exploited in the "
            "next 30 days (a prediction, not evidence).",
            attribution=epss.ATTRIBUTION,
            terms_url=epss.TERMS_URL,
            enable_variable="TI_EPSS_ENABLED",
            is_enabled=lambda settings: settings.epss_enabled,
            sync_interval=lambda settings: timedelta(minutes=settings.epss_sync_interval_minutes),
            initial_window=lambda _settings: epss.INITIAL_WINDOW,
            create_connector=lambda context: epss.create_epss_connector(
                context.settings, context.session_factory
            ),
            store_page=store_epss_page,
            count_records=_count_epss_scores,
        ),
    ]
    return {definition.name: definition for definition in definitions}


def _count_active_kev_entries(db: Session) -> int:
    return (
        db.scalar(select(func.count()).select_from(KevEntry).where(KevEntry.removed_at.is_(None)))
        or 0
    )


def _count_epss_scores(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(EpssScore)) or 0


SOURCES: Mapping[str, SourceDefinition] = _definitions()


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
    connector_factory: Callable[[ConnectorContext], SourceConnector[Any]] | None = None,
) -> SyncResult:
    """Run one synchronization of an enabled source (scheduled, manual or continuation)."""
    definition = get_source(source)
    if not definition.is_enabled(settings):
        raise SourceDisabledError(f"source {source!r} is disabled")
    context = ConnectorContext(settings=settings, session_factory=session_factory)
    connector = (connector_factory or definition.create_connector)(context)
    try:
        return synchronize_source(
            engine=engine,
            session_factory=session_factory,
            connector=connector,
            store=definition.store_page,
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
