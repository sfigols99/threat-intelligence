"""FastAPI dependencies: settings, database sessions and authentication."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from redis import Redis
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from threat_intelligence.accounts.models import User, UserSession
from threat_intelligence.accounts.passwords import PasswordService
from threat_intelligence.accounts.service import resolve_session
from threat_intelligence.config import Settings
from threat_intelligence.db import session_scope

SESSION_COOKIE_NAME = "ti_session"


@dataclass(frozen=True, slots=True)
class AppResources:
    """Process-wide resources created once per application instance."""

    settings: Settings
    engine: Engine
    session_factory: sessionmaker[Session]
    redis: Redis
    passwords: PasswordService


def get_resources(request: Request) -> AppResources:
    resources: AppResources = request.app.state.resources
    return resources


Resources = Annotated[AppResources, Depends(get_resources)]


def get_db(resources: Resources) -> Iterator[Session]:
    yield from session_scope(resources.session_factory)


DbSession = Annotated[Session, Depends(get_db)]


@dataclass(frozen=True, slots=True)
class AuthContext:
    user: User
    session: UserSession


def get_auth_context(request: Request, db: DbSession) -> AuthContext:
    """Authenticate the caller from the session cookie or fail with a generic 401."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    authenticated = resolve_session(db, token) if token else None
    if authenticated is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    return AuthContext(user=authenticated.user, session=authenticated.session)


Auth = Annotated[AuthContext, Depends(get_auth_context)]


def get_current_user(auth: Auth) -> User:
    return auth.user


CurrentUser = Annotated[User, Depends(get_current_user)]
