"""Registration, login, logout and owner-scoped session management."""

import uuid
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Response, status

from threat_intelligence.accounts import service
from threat_intelligence.api.deps import (
    SESSION_COOKIE_NAME,
    Auth,
    CurrentUser,
    DbSession,
    Resources,
)
from threat_intelligence.api.schemas import LoginRequest, RegisterRequest, SessionRead, UserRead

router = APIRouter(prefix="/auth", tags=["auth"])

INVALID_CREDENTIALS = "Invalid email or password"


def _set_session_cookie(response: Response, resources: Resources, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=resources.settings.session_ttl_hours * 3600,
        path="/",
        secure=resources.settings.session_cookie_secure,
        httponly=True,
        samesite="lax",
    )


def _clear_session_cookie(response: Response, resources: Resources) -> None:
    response.delete_cookie(
        SESSION_COOKIE_NAME,
        path="/",
        secure=resources.settings.session_cookie_secure,
        httponly=True,
        samesite="lax",
    )


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_403_FORBIDDEN: {"description": "Registration is disabled"},
        status.HTTP_409_CONFLICT: {"description": "Email already registered"},
    },
)
def register(payload: RegisterRequest, db: DbSession, resources: Resources) -> UserRead:
    if not resources.settings.registration_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Registration is disabled")
    try:
        user = service.register_user(db, resources.passwords, payload.email, payload.password)
    except service.EmailAlreadyRegisteredError:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Email already registered") from None
    db.commit()
    return UserRead.model_validate(user)


@router.post(
    "/login", responses={status.HTTP_401_UNAUTHORIZED: {"description": INVALID_CREDENTIALS}}
)
def login(
    payload: LoginRequest, db: DbSession, resources: Resources, response: Response
) -> UserRead:
    user = service.authenticate_user(db, resources.passwords, payload.email, payload.password)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail=INVALID_CREDENTIALS)
    issued = service.create_session(db, user, timedelta(hours=resources.settings.session_ttl_hours))
    db.commit()
    _set_session_cookie(response, resources, issued.token)
    return UserRead.model_validate(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(auth: Auth, db: DbSession, resources: Resources, response: Response) -> None:
    service.revoke_session(db, auth.user, auth.session.id)
    db.commit()
    _clear_session_cookie(response, resources)


@router.get("/me")
def me(user: CurrentUser) -> UserRead:
    return UserRead.model_validate(user)


@router.get("/sessions")
def list_sessions(auth: Auth, db: DbSession) -> list[SessionRead]:
    return [
        SessionRead(
            id=session.id,
            created_at=session.created_at,
            expires_at=session.expires_at,
            current=session.id == auth.session.id,
        )
        for session in service.list_active_sessions(db, auth.user)
    ]


@router.delete(
    "/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={status.HTTP_404_NOT_FOUND: {"description": "Session not found"}},
)
def revoke_session(
    session_id: uuid.UUID, auth: Auth, db: DbSession, resources: Resources, response: Response
) -> None:
    if not service.revoke_session(db, auth.user, session_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Session not found")
    db.commit()
    if session_id == auth.session.id:
        _clear_session_cookie(response, resources)
