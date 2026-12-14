"""Test helpers shared across modules."""

import os
from collections.abc import Callable

from fastapi import FastAPI
from fastapi.testclient import TestClient

from threat_intelligence.config import Settings

TEST_DATABASE_URL = os.environ.get(
    "TI_TEST_DATABASE_URL",
    "postgresql+psycopg://ti:ti-dev-password@127.0.0.1:5432/threat_intelligence_test",
)
TEST_REDIS_URL = os.environ.get("TI_TEST_REDIS_URL", "redis://127.0.0.1:6379/15")

TRUSTED_ORIGIN = "https://app.example.test"
PASSWORD = "correct horse battery staple"

AppFactory = Callable[..., FastAPI]
ClientFactory = Callable[[], TestClient]


def register(client: TestClient, email: str, password: str = PASSWORD) -> dict[str, object]:
    response = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert response.status_code == 201, response.text
    body: dict[str, object] = response.json()
    return body


def login(client: TestClient, email: str, password: str = PASSWORD) -> dict[str, object]:
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    body: dict[str, object] = response.json()
    return body


def register_and_login(client: TestClient, email: str) -> dict[str, object]:
    register(client, email)
    return login(client, email)


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "environment": "test",
        "database_url": TEST_DATABASE_URL,
        "redis_url": TEST_REDIS_URL,
        "log_format": "console",
        "registration_enabled": True,
        "session_cookie_secure": True,
        "trusted_origins": TRUSTED_ORIGIN,
    }
    values.update(overrides)
    return Settings.model_validate(values)


def migrate(revision: str = "head", *, downgrade: bool = False) -> None:
    from alembic import command

    from threat_intelligence.system.migrations import alembic_config

    config = alembic_config(TEST_DATABASE_URL)
    if downgrade:
        command.downgrade(config, revision)
    else:
        command.upgrade(config, revision)
