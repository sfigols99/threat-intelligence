"""Cross-user isolation for user-owned resources (TI-002, security boundaries).

Sessions are the first user-owned resource. Every future user-owned resource must
have equivalent negative tests: another user's identifiers behave exactly like
missing ones, and the owner's data is left untouched.
"""

import uuid

from fastapi.testclient import TestClient

from tests.helpers import ClientFactory, login, register_and_login


def _session_ids(client: TestClient) -> list[str]:
    response = client.get("/api/v1/auth/sessions")
    assert response.status_code == 200
    return [item["id"] for item in response.json()]


def test_user_lists_only_own_sessions(client_factory: ClientFactory) -> None:
    alice, bob = client_factory(), client_factory()
    register_and_login(alice, "alice@example.com")
    register_and_login(bob, "bob@example.com")
    alice_ids = _session_ids(alice)

    bob_sessions = bob.get("/api/v1/auth/sessions").json()

    assert len(bob_sessions) == 1
    assert bob_sessions[0]["current"] is True
    assert not set(alice_ids) & {s["id"] for s in bob_sessions}


def test_user_cannot_revoke_another_users_session(client_factory: ClientFactory) -> None:
    alice, bob = client_factory(), client_factory()
    register_and_login(alice, "alice@example.com")
    register_and_login(bob, "bob@example.com")
    (alice_session_id,) = _session_ids(alice)

    response = bob.delete(f"/api/v1/auth/sessions/{alice_session_id}")

    # Indistinguishable from a missing session, and Alice stays signed in.
    assert response.status_code == 404
    assert response.json() == {"detail": "Session not found"}
    assert alice.get("/api/v1/auth/me").status_code == 200
    assert _session_ids(alice) == [alice_session_id]


def test_guessed_session_id_returns_404(client: TestClient) -> None:
    register_and_login(client, "alice@example.com")

    response = client.delete(f"/api/v1/auth/sessions/{uuid.uuid4()}")

    assert response.status_code == 404


def test_malformed_session_id_is_rejected(client: TestClient) -> None:
    register_and_login(client, "alice@example.com")

    assert client.delete("/api/v1/auth/sessions/not-a-uuid").status_code == 422


def test_unauthenticated_requests_cannot_reach_user_resources(
    client_factory: ClientFactory,
) -> None:
    alice, anonymous = client_factory(), client_factory()
    register_and_login(alice, "alice@example.com")
    (alice_session_id,) = _session_ids(alice)

    assert anonymous.get("/api/v1/auth/sessions").status_code == 401
    assert anonymous.delete(f"/api/v1/auth/sessions/{alice_session_id}").status_code == 401
    assert alice.get("/api/v1/auth/me").status_code == 200


def test_owner_can_revoke_another_of_their_sessions(client_factory: ClientFactory) -> None:
    laptop, phone = client_factory(), client_factory()
    register_and_login(laptop, "alice@example.com")
    login(phone, "alice@example.com")
    sessions = laptop.get("/api/v1/auth/sessions").json()
    assert len(sessions) == 2
    phone_session_id = next(s["id"] for s in sessions if not s["current"])

    response = laptop.delete(f"/api/v1/auth/sessions/{phone_session_id}")

    assert response.status_code == 204
    assert "set-cookie" not in response.headers
    assert phone.get("/api/v1/auth/me").status_code == 401
    assert laptop.get("/api/v1/auth/me").status_code == 200
    # Revoking twice behaves like a missing session.
    assert laptop.delete(f"/api/v1/auth/sessions/{phone_session_id}").status_code == 404


def test_revoking_current_session_signs_out(client: TestClient) -> None:
    register_and_login(client, "alice@example.com")
    (current_id,) = _session_ids(client)

    response = client.delete(f"/api/v1/auth/sessions/{current_id}")

    assert response.status_code == 204
    assert "max-age=0" in response.headers["set-cookie"].lower()
    assert client.get("/api/v1/auth/me").status_code == 401
