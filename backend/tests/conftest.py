"""Shared fixtures. Tests run against real PostgreSQL and Redis instances.

Defaults match the local Compose stack (`make services`); override with
TI_TEST_DATABASE_URL and TI_TEST_REDIS_URL. The test database is created if missing
and migrated from scratch once per session.
"""

import os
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
from threat_intelligence.accounts.passwords import PasswordService
from threat_intelligence.api.deps import AppResources
from threat_intelligence.app import create_app
from threat_intelligence.db import create_db_engine, create_session_factory

# Modules that read settings at import time (the Celery app) must see test values.
os.environ["TI_DATABASE_URL"] = TEST_DATABASE_URL
os.environ["TI_REDIS_URL"] = TEST_REDIS_URL
os.environ["TI_ENVIRONMENT"] = "test"


def _ensure_database(url: str) -> None:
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
    _ensure_database(TEST_DATABASE_URL)
    migrate("base", downgrade=True)
    migrate("head")
    engine = create_db_engine(TEST_DATABASE_URL)
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def _clean_database(request: pytest.FixtureRequest) -> Iterator[None]:
    yield
    if "engine" in request.fixturenames:
        engine: Engine = request.getfixturevalue("engine")
        with engine.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE users, user_sessions, vulnerabilities,"
                    " vulnerability_source_records, vulnerability_cvss_metrics,"
                    " vulnerability_weaknesses, vulnerability_references,"
                    " vulnerability_affected_products, ingestion_runs,"
                    " ingestion_source_states RESTART IDENTITY CASCADE"
                )
            )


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
    client.flushdb()
    yield client
    client.flushdb()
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
