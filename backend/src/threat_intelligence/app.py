"""FastAPI application factory.

Run with: ``uvicorn --factory threat_intelligence.app:create_app``
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.exceptions import RequestValidationError
from redis import Redis

from threat_intelligence import __version__
from threat_intelligence.accounts.passwords import PasswordService
from threat_intelligence.api.deps import AppResources
from threat_intelligence.api.errors import validation_exception_handler
from threat_intelligence.api.middleware import (
    CrossOriginProtectionMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from threat_intelligence.api.routes import (
    auth,
    dashboard,
    feed,
    health,
    intelligence,
    vulnerabilities,
    watchlist,
)
from threat_intelligence.config import Settings, get_settings
from threat_intelligence.db import create_db_engine, create_session_factory
from threat_intelligence.logging_config import configure_logging

logger = logging.getLogger(__name__)


def create_resources(settings: Settings, passwords: PasswordService | None = None) -> AppResources:
    engine = create_db_engine(settings.database_url.get_secret_value())
    return AppResources(
        settings=settings,
        engine=engine,
        session_factory=create_session_factory(engine),
        redis=Redis.from_url(
            settings.redis_url.get_secret_value(), socket_connect_timeout=2, socket_timeout=2
        ),
        passwords=passwords or PasswordService(),
    )


def create_app(settings: Settings | None = None, resources: AppResources | None = None) -> FastAPI:
    settings = settings or (resources.settings if resources else get_settings())
    configure_logging(settings.log_level, settings.log_format)
    app_resources = resources or create_resources(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "api starting", extra={"version": __version__, "environment": settings.environment}
        )
        yield
        app_resources.redis.close()
        app_resources.engine.dispose()

    docs_enabled = not settings.is_production
    app = FastAPI(
        title="Threat Intelligence API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs_enabled else None,
    )
    app.state.resources = app_resources
    # Validation errors never echo submitted values (passwords, tokens) back to clients.
    app.add_exception_handler(RequestValidationError, validation_exception_handler)

    app.include_router(health.health_router)
    api_v1 = APIRouter(prefix="/api/v1")
    api_v1.include_router(auth.router)
    api_v1.include_router(health.system_router)
    api_v1.include_router(vulnerabilities.router)
    api_v1.include_router(intelligence.router)
    api_v1.include_router(watchlist.router)
    api_v1.include_router(feed.router)
    api_v1.include_router(dashboard.router)
    app.include_router(api_v1)

    # Starlette applies the last-added middleware outermost.
    app.add_middleware(CrossOriginProtectionMiddleware, trusted_origins=settings.trusted_origins)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)
    return app
