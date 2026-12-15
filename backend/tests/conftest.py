"""Shared fixtures. Tests run against real PostgreSQL and Redis instances.

Defaults target the disposable test services (`make test-services`); override with
TI_TEST_DATABASE_URL and TI_TEST_REDIS_URL. Destructive operations (schema reset,
truncation, flushing) go through tests/targets.py, which refuses any target that is
not demonstrably dedicated to tests.
"""

from collections.abc import Iterator

import pytest
from argon2 import PasswordHasher
from fastapi import FastAPI
from fastapi.testclient import TestClient
from redis import Redis
from sqlalchemy import Engine, make_url, text
from sqlalchemy.orm import Session, sessionmaker

from tests.helpers import (
    TEST_DATABASE_URL,
    TEST_REDIS_URL,
    AppFactory,
    ClientFactory,
    make_settings,
    migrate,
)
from tests.targets import (
    capture_and_override_application_targets,
    reset_database,
    reset_redis,
    truncate_tables,
    validate_database_url,
)
from threat_intelligence.accounts.passwords import PasswordService
from threat_intelligence.api.deps import AppResources
from threat_intelligence.app import create_app
from threat_intelligence.db import create_db_engine, create_session_factory

# Captured before the override so a test target equal to the application's is refused.
APPLICATION_TARGETS = capture_and_override_application_targets(TEST_DATABASE_URL, TEST_REDIS_URL)

# Every application table: emptied after each test that used the database.
APPLICATION_TABLES = (
    "users",
    "user_sessions",
    "vulnerabilities",
    "vulnerability_source_records",
    "vulnerability_cvss_metrics",
    "vulnerability_weaknesses",
    "vulnerability_references",
    "vulnerability_affected_products",
    "ingestion_runs",
    "ingestion_source_states",
    "kev_entries",
    "epss_scores",
    "watchlist_entries",
    "intelligence_items",
)


def _create_database_if_missing(url: str) -> None:
    validate_database_url(url, APPLICATION_TARGETS.database_url)
    target = make_url(url)
    admin_engine = create_db_engine(target.set(database="postgres").render_as_string(False))
    try:
        with admin_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            exists = conn.scalar(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": target.database},
            )
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{target.database}"'))
    finally:
        admin_engine.dispose()


@pytest.fixture(scope="session")
def engine() -> Iterator[Engine]:
    engine = reset_database(
        TEST_DATABASE_URL,
        APPLICATION_TARGETS.database_url,
        create_database=_create_database_if_missing,
        engine_factory=create_db_engine,
        migrate=migrate,
    )
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def _clean_database(request: pytest.FixtureRequest) -> Iterator[None]:
    yield
    if "engine" in request.fixturenames:
        engine: Engine = request.getfixturevalue("engine")
        target = validate_database_url(TEST_DATABASE_URL, APPLICATION_TARGETS.database_url)
        truncate_tables(engine, target.database, APPLICATION_TABLES)


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    with create_session_factory(engine)() as session:
        yield session


@pytest.fixture
def session_factory(engine: Engine) -> sessionmaker[Session]:
    return create_session_factory(engine)


@pytest.fixture
def redis_client() -> Iterator[Redis]:
    client = Redis.from_url(TEST_REDIS_URL, socket_connect_timeout=2, socket_timeout=2)
    reset_redis(client, TEST_REDIS_URL, APPLICATION_TARGETS.redis_url)
    yield client
    reset_redis(client, TEST_REDIS_URL, APPLICATION_TARGETS.redis_url)
    client.close()


@pytest.fixture(scope="session")
def passwords() -> PasswordService:
    # Low-cost parameters keep tests fast; production defaults are tested separately.
    return PasswordService(PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1))


@pytest.fixture
def app_factory(engine: Engine, redis_client: Redis, passwords: PasswordService) -> AppFactory:
    def factory(**overrides: object) -> FastAPI:
        settings = make_settings(**overrides)
        resources = AppResources(
            settings=settings,
            engine=engine,
            session_factory=create_session_factory(engine),
            redis=redis_client,
            passwords=passwords,
        )
        return create_app(resources=resources)

    return factory


@pytest.fixture
def app(app_factory: AppFactory) -> FastAPI:
    return app_factory()


@pytest.fixture
def client_factory(app: FastAPI) -> ClientFactory:
    """Each client has its own cookie jar, i.e. represents a separate browser."""

    def factory() -> TestClient:
        return TestClient(app, base_url="https://testserver")

    return factory


@pytest.fixture
def client(client_factory: ClientFactory) -> TestClient:
    return client_factory()
