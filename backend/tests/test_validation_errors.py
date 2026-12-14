"""422 responses never echo submitted values such as passwords."""

import pytest
from fastapi.testclient import TestClient

from tests.helpers import register_and_login

# Distinctive values that must never appear in any response.
SHORT_SECRET = "Zq7!short"  # below the registration minimum
LONG_SECRET = "Zq7!long-" + "x" * 130  # above the maximum
VALID_SECRET = "Zq7!valid-length-secret"  # valid length, used where another field fails
SECRETS = (SHORT_SECRET, LONG_SECRET, VALID_SECRET)

ENDPOINTS = ["/api/v1/auth/register", "/api/v1/auth/login"]


def _assert_no_secret(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text
        assert secret[:9] not in text  # no partial echo either


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize(
    ("payload", "expected_loc", "expected_type"),
    [
        (
            {"email": "alice@example.com", "password": LONG_SECRET},
            ["body", "password"],
            "string_too_long",
        ),
        ({"password": VALID_SECRET}, ["body", "email"], "missing"),  # error input is the whole body
        ({"email": "not-an-email", "password": VALID_SECRET}, ["body", "email"], "value_error"),
        (
            {"email": "alice@example.com", "password": VALID_SECRET, "role": VALID_SECRET},
            ["body", "role"],
            "extra_forbidden",
        ),
    ],
    ids=["too-long-password", "missing-field", "invalid-email", "extra-field"],
)
def test_validation_errors_do_not_echo_input(
    client: TestClient,
    endpoint: str,
    payload: dict[str, object],
    expected_loc: list[str],
    expected_type: str,
) -> None:
    response = client.post(endpoint, json=payload)

    assert response.status_code == 422
    issue = next(i for i in response.json()["detail"] if i["type"] == expected_type)
    assert set(issue) <= {"loc", "type", "msg", "ctx"}
    assert issue["loc"] == expected_loc
    _assert_no_secret(response.text)


def test_too_short_registration_password_is_not_echoed(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/register", json={"email": "alice@example.com", "password": SHORT_SECRET}
    )

    assert response.status_code == 422
    assert response.json() == {
        "detail": [
            {
                "loc": ["body", "password"],
                "type": "string_too_short",
                "msg": "Value is too short.",
                "ctx": {"min_length": 12},
            }
        ]
    }
    _assert_no_secret(response.text)


@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize(
    "raw_body",
    [f'"{VALID_SECRET}"', f'["{VALID_SECRET}"]', f'{{"password": "{VALID_SECRET}"'],
    ids=["json-string", "json-array", "truncated-json"],
)
def test_whole_body_errors_do_not_echo_input(
    client: TestClient, endpoint: str, raw_body: str
) -> None:
    response = client.post(endpoint, content=raw_body, headers={"Content-Type": "application/json"})

    assert response.status_code == 422
    for issue in response.json()["detail"]:
        assert set(issue) <= {"loc", "type", "msg", "ctx"}
    _assert_no_secret(response.text)


def test_path_parameter_errors_use_controlled_messages(client: TestClient) -> None:
    register_and_login(client, "alice@example.com")

    response = client.delete(f"/api/v1/auth/sessions/{VALID_SECRET}")

    assert response.status_code == 422
    assert response.json() == {
        "detail": [
            {"loc": ["path", "session_id"], "type": "uuid_parsing", "msg": "Value must be a UUID."}
        ]
    }
