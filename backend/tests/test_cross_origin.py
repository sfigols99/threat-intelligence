"""Cross-origin (CSRF) protection for state-changing requests."""

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from tests.helpers import PASSWORD, TRUSTED_ORIGIN, register, register_and_login
from threat_intelligence.api.middleware import CrossOriginProtectionMiddleware


async def _noop_app(scope: object, receive: object, send: object) -> None:
    raise AssertionError("not called")


PROTECTION = CrossOriginProtectionMiddleware(_noop_app, trusted_origins=[TRUSTED_ORIGIN])


@pytest.mark.parametrize(
    ("headers", "allowed"),
    [
        ({"sec-fetch-site": "same-origin"}, True),
        ({"sec-fetch-site": "none"}, True),
        ({"sec-fetch-site": "cross-site", "origin": "https://evil.example"}, False),
        ({"sec-fetch-site": "same-site", "origin": "https://sub.example.test"}, False),
        ({"sec-fetch-site": "cross-site"}, False),
        ({"sec-fetch-site": "cross-site", "origin": TRUSTED_ORIGIN}, True),
        ({"sec-fetch-site": "cross-site", "origin": TRUSTED_ORIGIN.upper()}, True),
        ({}, True),  # non-browser client
        ({"origin": "https://evil.example", "host": "api.example.test"}, False),
        ({"origin": "null", "host": "api.example.test"}, False),
        ({"origin": "https://api.example.test", "host": "api.example.test"}, True),
        ({"origin": TRUSTED_ORIGIN, "host": "api.internal:8000"}, True),
    ],
)
def test_cross_origin_decision_matrix(headers: dict[str, str], allowed: bool) -> None:
    assert PROTECTION.is_allowed(Headers(headers=headers)) is allowed


def test_rejects_cross_site_login(client: TestClient) -> None:
    register(client, "alice@example.com")

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": PASSWORD},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Cross-origin request rejected"}
    assert "set-cookie" not in response.headers
    assert "x-request-id" in response.headers


def test_rejects_cross_site_logout_with_valid_cookie(client: TestClient) -> None:
    register_and_login(client, "alice@example.com")

    response = client.post(
        "/api/v1/auth/logout",
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )

    assert response.status_code == 403
    assert client.get("/api/v1/auth/me").status_code == 200


def test_allows_same_origin_browser_requests(client: TestClient) -> None:
    register(client, "alice@example.com")

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": PASSWORD},
        headers={"Origin": "https://app.local", "Sec-Fetch-Site": "same-origin"},
    )

    assert response.status_code == 200


def test_allows_trusted_origin(client: TestClient) -> None:
    register(client, "alice@example.com")

    response = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": PASSWORD},
        headers={"Origin": TRUSTED_ORIGIN, "Sec-Fetch-Site": "same-site"},
    )

    assert response.status_code == 200


def test_safe_methods_are_not_blocked(client: TestClient) -> None:
    response = client.get(
        "/health/live", headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
    )

    assert response.status_code == 200
