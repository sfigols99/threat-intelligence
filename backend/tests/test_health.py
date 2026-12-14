"""Liveness, readiness and system status endpoints."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from redis import Redis
from sqlalchemy import Engine

from tests.helpers import AppFactory, make_settings, register_and_login
from threat_intelligence.app import create_app
from threat_intelligence.system import checks

UNREACHABLE_DATABASE = "postgresql+psycopg://ti:secret-password@127.0.0.1:1/unreachable"
UNREACHABLE_REDIS = "redis://:secret-password@127.0.0.1:1/0"


def test_liveness(client: TestClient) -> None:
    response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert len(response.headers["x-request-id"]) == 32


def test_readiness_when_dependencies_are_available(client: TestClient) -> None:
    response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "checks": {"database": "ok", "redis": "ok"},
    }


def test_readiness_reports_pending_migrations(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(checks, "expected_heads", lambda: frozenset({"future-revision"}))

    response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "pending_migrations"


@pytest.mark.parametrize(
    ("overrides", "failing"),
    [
        ({"database_url": UNREACHABLE_DATABASE}, "database"),
        ({"redis_url": UNREACHABLE_REDIS}, "redis"),
    ],
)
def test_readiness_fails_without_leaking_details(
    overrides: dict[str, str], failing: str, engine: Engine, redis_client: Redis
) -> None:
    app = create_app(make_settings(**overrides))

    with TestClient(app, base_url="https://testserver") as client:  # lifespan closes resources
        response = client.get("/health/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["checks"][failing] == "unavailable"
    assert "secret-password" not in response.text
    assert "127.0.0.1" not in response.text


def test_request_id_is_propagated_when_valid(client: TestClient) -> None:
    response = client.get("/health/live", headers={"X-Request-ID": "trace-123.abc"})

    assert response.headers["x-request-id"] == "trace-123.abc"


@pytest.mark.parametrize("value", ["x" * 65, "bad id", "<script>", "a\tb"])
def test_untrusted_request_id_is_replaced(client: TestClient, value: str) -> None:
    response = client.get("/health/live", headers={"X-Request-ID": value})

    assert response.headers["x-request-id"] != value
    assert len(response.headers["x-request-id"]) == 32


def test_docs_disabled_in_production(app_factory: AppFactory) -> None:
    production = TestClient(app_factory(environment="production"), base_url="https://testserver")
    development = TestClient(app_factory(), base_url="https://testserver")

    assert production.get("/api/openapi.json").status_code == 404
    assert production.get("/api/docs").status_code == 404
    assert development.get("/api/openapi.json").status_code == 200


class TestSystemStatus:
    def test_requires_authentication(self, client: TestClient) -> None:
        assert client.get("/api/v1/system/status").status_code == 401

    def test_worker_status_unknown_without_heartbeat(self, client: TestClient) -> None:
        register_and_login(client, "alice@example.com")

        body = client.get("/api/v1/system/status").json()

        assert body["checks"] == {"database": "ok", "redis": "ok"}
        assert body["worker"] == {"status": "unknown", "last_heartbeat_at": None}
        assert body["environment"] == "test"

    def test_worker_status_ok_after_heartbeat(
        self, client: TestClient, redis_client: Redis
    ) -> None:
        register_and_login(client, "alice@example.com")
        at = checks.record_worker_heartbeat(redis_client)

        worker = client.get("/api/v1/system/status").json()["worker"]

        assert worker["status"] == "ok"
        assert datetime.fromisoformat(worker["last_heartbeat_at"]) == at

    def test_worker_status_stale_after_missed_heartbeats(
        self, client: TestClient, redis_client: Redis
    ) -> None:
        register_and_login(client, "alice@example.com")
        checks.record_worker_heartbeat(redis_client, datetime.now(UTC) - timedelta(hours=1))

        assert client.get("/api/v1/system/status").json()["worker"]["status"] == "stale"


class TestWorkerHeartbeatParsing:
    def test_malformed_value_is_unknown(self, redis_client: Redis) -> None:
        redis_client.set(checks.HEARTBEAT_KEY, "not-a-date")

        assert checks.read_worker_heartbeat(redis_client) is None

    def test_naive_timestamp_is_unknown(self, redis_client: Redis) -> None:
        redis_client.set(checks.HEARTBEAT_KEY, "2026-01-01T00:00:00")

        assert checks.read_worker_heartbeat(redis_client) is None

    def test_unreachable_redis_is_unknown(self) -> None:
        with Redis.from_url(UNREACHABLE_REDIS, socket_connect_timeout=1) as client:
            assert checks.read_worker_heartbeat(client) is None

    @pytest.mark.parametrize(
        ("age", "expected"),
        [
            (None, checks.WorkerStatus.UNKNOWN),
            (timedelta(seconds=10), checks.WorkerStatus.OK),
            (timedelta(seconds=180), checks.WorkerStatus.OK),
            (timedelta(seconds=181), checks.WorkerStatus.STALE),
        ],
    )
    def test_status_thresholds(self, age: timedelta | None, expected: checks.WorkerStatus) -> None:
        now = datetime(2026, 1, 1, tzinfo=UTC)
        last = None if age is None else now - age

        assert checks.worker_status(last, timedelta(seconds=60), now=now) is expected
