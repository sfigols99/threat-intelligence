"""Typed application settings loaded from ``TI_*`` environment variables."""

from functools import lru_cache
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

Environment = Literal["development", "test", "production"]


class Settings(BaseSettings):
    """Runtime configuration. Secrets are wrapped in ``SecretStr`` so they never appear in reprs."""

    model_config = SettingsConfigDict(env_prefix="TI_", extra="ignore", frozen=True)

    environment: Environment = "development"
    database_url: SecretStr
    redis_url: SecretStr

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["json", "console"] = "json"

    session_ttl_hours: int = Field(default=168, ge=1, le=24 * 30)
    session_cookie_secure: bool = True
    registration_enabled: bool = False
    trusted_origins: Annotated[tuple[str, ...], NoDecode] = ()

    worker_heartbeat_interval_seconds: int = Field(default=60, ge=5, le=3600)

    @field_validator("trusted_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return tuple(item.strip() for item in value.split(",") if item.strip())
        return value

    @field_validator("trusted_origins")
    @classmethod
    def _validate_origins(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized = []
        for origin in value:
            parts = urlsplit(origin)
            if (
                parts.scheme not in {"http", "https"}
                or not parts.netloc
                or parts.path not in {"", "/"}
                or parts.query
                or parts.fragment
            ):
                raise ValueError(f"Invalid trusted origin {origin!r}; use scheme://host[:port]")
            normalized.append(f"{parts.scheme}://{parts.netloc}".lower())
        return tuple(normalized)

    @model_validator(mode="after")
    def _production_guards(self) -> Self:
        if self.environment == "production" and not self.session_cookie_secure:
            raise ValueError("TI_SESSION_COOKIE_SECURE must be true in production")
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    """Return process-wide settings, read once from the environment."""
    return Settings()  # required values come from the environment
