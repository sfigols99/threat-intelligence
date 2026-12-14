"""Registration, login, logout and session lifecycle (TI-002)."""

import dataclasses
import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from tests.helpers import PASSWORD, AppFactory, login, register, register_and_login
from threat_intelligence.accounts.models import User, UserSession
from threat_intelligence.accounts.passwords import PasswordService
from threat_intelligence.api.deps import SESSION_COOKIE_NAME
from threat_intelligence.app import create_app
from threat_intelligence.config import Settings


def _session_cookie_header(response_headers: list[str]) -> str:
    matches = [h for h in response_headers if h.startswith(f"{SESSION_COOKIE_NAME}=")]
    assert len(matches) == 1, response_headers
    return matches[0]


class TestRegistration:
    def test_registers_user_with_normalized_email(self, client: TestClient, db: Session) -> None:
        body = register(client, "  Alice@Example.COM ")

        assert body["email"] == "alice@example.com"
        assert set(body) == {"id", "email", "created_at"}
        user = db.scalar(select(User).where(User.email == "alice@example.com"))
        assert user is not None
        assert user.password_hash != PASSWORD
        assert user.password_hash.startswith("$argon2id$")

    def test_registration_does_not_start_a_session(self, client: TestClient) -> None:
        register(client, "alice@example.com")

        assert SESSION_COOKIE_NAME not in client.cookies
        assert client.get("/api/v1/auth/me").status_code == 401

    def test_rejects_duplicate_email_case_insensitively(self, client: TestClient) -> None:
        register(client, "alice@example.com")

        response = client.post(
            "/api/v1/auth/register", json={"email": "ALICE@example.com", "password": PASSWORD}
        )

        assert response.status_code == 409
        assert response.json() == {"detail": "Email already registered"}

    def test_registration_disabled(self, app_factory: AppFactory) -> None:
        client = TestClient(app_factory(registration_enabled=False), base_url="https://testserver")

        response = client.post(
            "/api/v1/auth/register", json={"email": "alice@example.com", "password": PASSWORD}
        )

        assert response.status_code == 403

    @pytest.mark.parametrize(
        "payload",
        [
            {"email": "alice@example.com", "password": "short"},
            {"email": "alice@example.com", "password": "x" * 129},
            {"email": "not-an-email", "password": PASSWORD},
            {"email": "alice@example.com"},
            {"email": "alice@example.com", "password": PASSWORD, "is_active": False},
        ],
        ids=["short-password", "long-password", "invalid-email", "missing-password", "extra"],
    )
    def test_rejects_invalid_payloads(self, client: TestClient, payload: dict[str, object]) -> None:
        response = client.post("/api/v1/auth/register", json=payload)

        assert response.status_code == 422

    def test_rejects_non_json_body(self, client: TestClient) -> None:
        response = client.post(
            "/api/v1/auth/register",
            content=f"email=alice@example.com&password={PASSWORD}",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

        assert response.status_code == 422


class TestLogin:
    def test_login_sets_hardened_session_cookie(self, client: TestClient) -> None:
        register(client, "alice@example.com")

        response = client.post(
            "/api/v1/auth/login", json={"email": "Alice@Example.com", "password": PASSWORD}
        )

        assert response.status_code == 200
        assert response.json()["email"] == "alice@example.com"
        cookie = _session_cookie_header(response.headers.get_list("set-cookie")).lower()
        assert "httponly" in cookie
        assert "samesite=lax" in cookie
        assert "secure" in cookie
        assert "path=/" in cookie
        assert f"max-age={168 * 3600}" in cookie
        assert response.headers["cache-control"] == "no-store"

    def test_cookie_secure_flag_follows_settings(self, app_factory: AppFactory) -> None:
        client = TestClient(app_factory(session_cookie_secure=False), base_url="http://testserver")
        register(client, "alice@example.com")

        response = client.post(
            "/api/v1/auth/login", json={"email": "alice@example.com", "password": PASSWORD}
        )

        assert "secure" not in _session_cookie_header(response.headers.get_list("set-cookie"))

    def test_me_returns_current_user(self, client: TestClient) -> None:
        user = register_and_login(client, "alice@example.com")

        response = client.get("/api/v1/auth/me")

        assert response.status_code == 200
        assert response.json() == user

    @pytest.mark.parametrize(
        ("email", "password"),
        [("alice@example.com", "wrong password!!"), ("nobody@example.com", PASSWORD)],
        ids=["wrong-password", "unknown-email"],
    )
    def test_invalid_credentials_return_generic_401(
        self, client: TestClient, email: str, password: str
    ) -> None:
        register(client, "alice@example.com")

        response = client.post("/api/v1/auth/login", json={"email": email, "password": password})

        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid email or password"}
        assert "set-cookie" not in response.headers

    def test_inactive_user_cannot_log_in(self, client: TestClient, db: Session) -> None:
        register(client, "alice@example.com")
        db.execute(update(User).values(is_active=False))
        db.commit()

        response = client.post(
            "/api/v1/auth/login", json={"email": "alice@example.com", "password": PASSWORD}
        )

        assert response.status_code == 401

    def test_session_token_is_stored_only_as_sha256_digest(
        self, client: TestClient, db: Session
    ) -> None:
        register_and_login(client, "alice@example.com")
        token = client.cookies[SESSION_COOKIE_NAME]

        stored = db.scalars(select(UserSession.token_hash)).all()

        assert stored == [hashlib.sha256(token.encode()).hexdigest()]
        assert token not in stored

    def test_password_hash_is_upgraded_when_parameters_change(
        self, app_factory: AppFactory, client: TestClient, db: Session
    ) -> None:
        register(client, "alice@example.com")
        old_hash = db.scalars(select(User.password_hash)).one()
        stronger = PasswordService(PasswordHasher(time_cost=2, memory_cost=2048, parallelism=1))
        app = app_factory()
        app.state.resources = dataclasses.replace(app.state.resources, passwords=stronger)

        login(TestClient(app, base_url="https://testserver"), "alice@example.com")

        db.expire_all()
        new_hash = db.scalars(select(User.password_hash)).one()
        assert new_hash != old_hash
        assert "m=2048,t=2" in new_hash


class TestSessionValidation:
    def test_requires_authentication(self, client: TestClient) -> None:
        response = client.get("/api/v1/auth/me")

        assert response.status_code == 401
        assert response.json() == {"detail": "Not authenticated"}

    @pytest.mark.parametrize("token", ["garbage", "x" * 5000, ""])
    def test_rejects_unknown_or_malformed_tokens(self, client: TestClient, token: str) -> None:
        client.cookies.set(SESSION_COOKIE_NAME, token)

        assert client.get("/api/v1/auth/me").status_code == 401

    def test_rejects_expired_session(self, client: TestClient, db: Session) -> None:
        register_and_login(client, "alice@example.com")
        db.execute(update(UserSession).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        db.commit()

        assert client.get("/api/v1/auth/me").status_code == 401

    def test_rejects_session_of_deactivated_user(self, client: TestClient, db: Session) -> None:
        register_and_login(client, "alice@example.com")
        db.execute(update(User).values(is_active=False))
        db.commit()

        assert client.get("/api/v1/auth/me").status_code == 401

    def test_session_expiry_uses_configured_ttl(self, app_factory: AppFactory, db: Session) -> None:
        client = TestClient(app_factory(session_ttl_hours=2), base_url="https://testserver")
        before = datetime.now(UTC)
        register_and_login(client, "alice@example.com")

        session = db.scalars(select(UserSession)).one()

        assert before + timedelta(hours=2) <= session.expires_at
        assert session.expires_at <= datetime.now(UTC) + timedelta(hours=2)


class TestLogout:
    def test_logout_revokes_session_and_clears_cookie(self, client: TestClient) -> None:
        register_and_login(client, "alice@example.com")
        token = client.cookies[SESSION_COOKIE_NAME]

        response = client.post("/api/v1/auth/logout")

        assert response.status_code == 204
        cookie = _session_cookie_header(response.headers.get_list("set-cookie")).lower()
        assert "max-age=0" in cookie
        assert client.get("/api/v1/auth/me").status_code == 401

        # The token cannot be replayed after logout.
        replay = TestClient(client.app, base_url="https://testserver")
        replay.cookies.set(SESSION_COOKIE_NAME, token)
        assert replay.get("/api/v1/auth/me").status_code == 401

    def test_logout_requires_authentication(self, client: TestClient) -> None:
        assert client.post("/api/v1/auth/logout").status_code == 401


def test_default_password_hasher_uses_argon2id_rfc9106_profile() -> None:
    password_hash = PasswordService().hash(PASSWORD)

    assert password_hash.startswith("$argon2id$v=19$m=65536,t=3,p=4$")


def test_create_app_from_settings_builds_resources() -> None:
    settings = Settings.model_validate(
        {
            "environment": "test",
            "database_url": "postgresql+psycopg://u:p@127.0.0.1:1/none",
            "redis_url": "redis://127.0.0.1:6379/15",
        }
    )

    app = create_app(settings)

    with TestClient(app, base_url="https://testserver") as client:  # lifespan closes resources
        assert app.state.resources.settings is settings
        assert client.get("/health/live").status_code == 200
