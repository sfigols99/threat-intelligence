"""Liveness, readiness and authenticated system status."""

from datetime import timedelta

from fastapi import APIRouter, Response, status

from threat_intelligence import __version__
from threat_intelligence.api.deps import CurrentUser, Resources
from threat_intelligence.api.schemas import (
    LivenessResponse,
    ReadinessChecks,
    ReadinessResponse,
    SystemStatusResponse,
    WorkerStatusRead,
)
from threat_intelligence.system.checks import (
    CheckStatus,
    check_database,
    check_redis,
    read_worker_heartbeat,
    worker_status,
)

health_router = APIRouter(prefix="/health", tags=["health"])
system_router = APIRouter(prefix="/system", tags=["system"])


def _run_checks(resources: Resources) -> ReadinessChecks:
    return ReadinessChecks(
        database=check_database(resources.engine), redis=check_redis(resources.redis)
    )


@health_router.get("/live")
def live() -> LivenessResponse:
    """The process is running and serving requests. Does not touch dependencies."""
    return LivenessResponse()


@health_router.get(
    "/ready",
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ReadinessResponse}},
)
def ready(resources: Resources, response: Response) -> ReadinessResponse:
    """The database is reachable with the schema at head, and Redis is reachable."""
    checks = _run_checks(resources)
    is_ready = checks.database == CheckStatus.OK and checks.redis == CheckStatus.OK
    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return ReadinessResponse(status="ready" if is_ready else "not_ready", checks=checks)


@system_router.get("/status")
def system_status(resources: Resources, _user: CurrentUser) -> SystemStatusResponse:
    """Dependency and background worker status for signed-in users."""
    last_heartbeat = read_worker_heartbeat(resources.redis)
    interval = timedelta(seconds=resources.settings.worker_heartbeat_interval_seconds)
    return SystemStatusResponse(
        version=__version__,
        environment=resources.settings.environment,
        checks=_run_checks(resources),
        worker=WorkerStatusRead(
            status=worker_status(last_heartbeat, interval), last_heartbeat_at=last_heartbeat
        ),
    )
