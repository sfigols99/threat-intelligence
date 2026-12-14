"""Account domain logic: registration, authentication and owner-scoped session management.

Functions flush but never commit; the caller owns the transaction boundary.
"""

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from threat_intelligence.accounts.models import User, UserSession
from threat_intelligence.accounts.passwords import PasswordService

# token_urlsafe(32) yields 43 characters; anything far longer is not one of our tokens.
MAX_TOKEN_LENGTH = 128


class EmailAlreadyRegisteredError(Exception):
    """Raised when registering an email that already has an account."""


@dataclass(frozen=True, slots=True)
class IssuedSession:
    """A newly created session and its plaintext token (returned to the client once)."""

    token: str
    session: UserSession


@dataclass(frozen=True, slots=True)
class AuthenticatedSession:
    user: User
    session: UserSession


def normalize_email(email: str) -> str:
    return email.strip().lower()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def utcnow() -> datetime:
    return datetime.now(UTC)


def register_user(db: Session, passwords: PasswordService, email: str, password: str) -> User:
    email = normalize_email(email)
    if db.scalar(select(User.id).where(User.email == email)) is not None:
        raise EmailAlreadyRegisteredError
    user = User(email=email, password_hash=passwords.hash(password))
    try:
        with db.begin_nested():  # savepoint: the insert is flushed when the block exits
            db.add(user)
    except IntegrityError as exc:  # concurrent registration of the same email
        raise EmailAlreadyRegisteredError from exc
    return user


def authenticate_user(
    db: Session, passwords: PasswordService, email: str, password: str
) -> User | None:
    """Return the active user for valid credentials, otherwise ``None``."""
    user = db.scalar(select(User).where(User.email == normalize_email(email)))
    if user is None:
        passwords.verify_dummy(password)
        return None
    if not passwords.verify(user.password_hash, password) or not user.is_active:
        return None
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash(password)
        db.flush()
    return user


def create_session(db: Session, user: User, ttl: timedelta) -> IssuedSession:
    token = secrets.token_urlsafe(32)
    session = UserSession(user_id=user.id, token_hash=hash_token(token), expires_at=utcnow() + ttl)
    db.add(session)
    db.flush()
    return IssuedSession(token=token, session=session)


def resolve_session(db: Session, token: str) -> AuthenticatedSession | None:
    """Return the session and user for a valid, unexpired, unrevoked token."""
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(
            UserSession.token_hash == hash_token(token),
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > utcnow(),
            User.is_active.is_(True),
        )
    ).one_or_none()
    if row is None:
        return None
    return AuthenticatedSession(user=row.User, session=row.UserSession)


def list_active_sessions(db: Session, owner: User) -> list[UserSession]:
    return list(
        db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == owner.id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > utcnow(),
            )
            .order_by(UserSession.created_at.desc(), UserSession.id)
        )
    )


def revoke_session(db: Session, owner: User, session_id: uuid.UUID) -> bool:
    """Revoke one of the owner's active sessions. Returns False if none matched.

    Ownership is part of the UPDATE predicate, so another user's session is
    indistinguishable from a missing one.
    """
    result = db.execute(
        update(UserSession)
        .where(
            UserSession.id == session_id,
            UserSession.user_id == owner.id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=utcnow())
        .returning(UserSession.id)
    )
    return result.scalar_one_or_none() is not None
