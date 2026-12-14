"""Account service edge cases not reachable through the HTTP API."""

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from tests.helpers import PASSWORD
from threat_intelligence.accounts import service
from threat_intelligence.accounts.models import User
from threat_intelligence.accounts.passwords import PasswordService


def test_concurrent_registration_of_same_email_is_reported_as_duplicate(
    db: Session, passwords: PasswordService, monkeypatch: pytest.MonkeyPatch
) -> None:
    service.register_user(db, passwords, "alice@example.com", PASSWORD)
    db.commit()
    # Simulate the race: the existence pre-check runs before the other insert commits.
    monkeypatch.setattr(db, "scalar", lambda *_args, **_kwargs: None)

    with pytest.raises(service.EmailAlreadyRegisteredError):
        service.register_user(db, passwords, "ALICE@example.com", PASSWORD)

    # The savepoint rollback leaves the outer transaction usable.
    db.rollback()
    assert db.scalars(select(User.email)).all() == ["alice@example.com"]


def test_resolve_session_rejects_empty_and_oversized_tokens(db: Session) -> None:
    assert service.resolve_session(db, "") is None
    assert service.resolve_session(db, "a" * (service.MAX_TOKEN_LENGTH + 1)) is None


def test_invalid_stored_hash_fails_verification(passwords: PasswordService) -> None:
    assert passwords.verify("not-an-argon2-hash", PASSWORD) is False
