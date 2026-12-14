"""Request and response contracts for the HTTP API."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from threat_intelligence.accounts.passwords import PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH
from threat_intelligence.system.checks import CheckStatus, WorkerStatus


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterRequest(StrictModel):
    email: EmailStr = Field(max_length=320)
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)


class LoginRequest(StrictModel):
    email: EmailStr = Field(max_length=320)
    # Length is bounded but not policy-checked, so that policy changes never lock users out.
    password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    created_at: datetime


class SessionRead(BaseModel):
    id: uuid.UUID
    created_at: datetime
    expires_at: datetime
    current: bool


class LivenessResponse(BaseModel):
    status: Literal["ok"] = "ok"


class ReadinessChecks(BaseModel):
    database: CheckStatus
    redis: CheckStatus


class ReadinessResponse(BaseModel):
    status: Literal["ready", "not_ready"]
    checks: ReadinessChecks


class WorkerStatusRead(BaseModel):
    status: WorkerStatus
    last_heartbeat_at: datetime | None


class SystemStatusResponse(BaseModel):
    version: str
    environment: str
    checks: ReadinessChecks
    worker: WorkerStatusRead
