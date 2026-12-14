"""Intelligence source status and freshness. Requires a signed-in user.

Read-only by design: synchronization is triggered by the scheduler or by an operator
with the administrative CLI (``python -m threat_intelligence.cli sync <source>``), never
through the HTTP API.
"""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, status

from threat_intelligence.api.deps import CurrentUser, DbSession, Resources
from threat_intelligence.api.intelligence_schemas import (
    IngestionRunRead,
    SourceDetailRead,
    SourceStatusRead,
)
from threat_intelligence.ingestion.registry import SOURCES
from threat_intelligence.ingestion.status import all_source_statuses, recent_runs, source_status

router = APIRouter(prefix="/intelligence", tags=["intelligence"])

RECENT_RUNS_LIMIT = 20


@router.get("/sources")
def list_sources(db: DbSession, resources: Resources, _user: CurrentUser) -> list[SourceStatusRead]:
    """Status, last run and data freshness of every intelligence source."""
    now = datetime.now(UTC)
    return [
        SourceStatusRead.build(item) for item in all_source_statuses(db, resources.settings, now)
    ]


@router.get(
    "/sources/{source}",
    responses={status.HTTP_404_NOT_FOUND: {"description": "Source not found"}},
)
def get_source(
    source: Annotated[str, Path(pattern=r"^[a-z][a-z0-9_-]{0,31}$")],
    db: DbSession,
    resources: Resources,
    _user: CurrentUser,
) -> SourceDetailRead:
    """One source's status with its most recent runs."""
    definition = SOURCES.get(source)
    if definition is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Source not found")
    item = source_status(db, resources.settings, definition, datetime.now(UTC))
    return SourceDetailRead(
        **SourceStatusRead.build(item).model_dump(),
        recent_runs=[
            IngestionRunRead.build(run) for run in recent_runs(db, source, RECENT_RUNS_LIMIT)
        ],
    )
