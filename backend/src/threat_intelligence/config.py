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

    # NVD CVE API 2.0 connector. Disabled unless explicitly enabled, so that no outbound
    # requests are made by default (tests, CI). The API key is optional.
    nvd_enabled: bool = False
    nvd_api_key: SecretStr | None = None
    nvd_initial_sync_days: int = Field(default=30, ge=1, le=3650)
    # NVD asks clients not to poll for updates more than once every two hours.
    nvd_sync_interval_minutes: int = Field(default=120, ge=120, le=7 * 24 * 60)
    nvd_results_per_page: int = Field(default=1000, ge=50, le=2000)
    nvd_request_timeout_seconds: float = Field(default=60.0, ge=5.0, le=300.0)
    nvd_max_attempts: int = Field(default=5, ge=1, le=10)

    # CISA Known Exploited Vulnerabilities catalog (CC0). "github" reads CISA's official
    # cisagov/kev-data mirror; "cisa" reads the feed file on www.cisa.gov.
    kev_enabled: bool = False
    kev_endpoint: Literal["github", "cisa"] = "github"
    kev_sync_interval_minutes: int = Field(default=360, ge=60, le=7 * 24 * 60)

    # FIRST EPSS scores for the CVEs in the catalog. Off by default: the API terms and
    # limits must be verified by the operator before enabling it (docs/INGESTION.md).
    epss_enabled: bool = False
    epss_sync_interval_minutes: int = Field(default=1440, ge=360, le=7 * 24 * 60)

    # Intelligence feed: keys of vetted feeds to enable (see ingestion/sources/feeds.py and
    # docs/INGESTION.md), comma-separated in TI_FEEDS. Empty: no feed is read.
    feeds: Annotated[tuple[str, ...], NoDecode] = ()
    feeds_sync_interval_minutes: int = Field(default=60, ge=30, le=24 * 60)

    # Wall-clock budget for one ingestion task. Longer synchronizations checkpoint and
    # continue in a follow-up task, which keeps every task below the Celery time limits.
    ingestion_run_budget_seconds: int = Field(default=1800, ge=60, le=2400)

    @field_validator("nvd_api_key", mode="before")
    @classmethod
    def _empty_key_is_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("feeds", mode="before")
    @classmethod
    def _split_feeds(cls, value: object) -> object:
        if isinstance(value, str):
            return tuple(item.strip().lower() for item in value.split(",") if item.strip())
        return value

    @field_validator("feeds")
    @classmethod
    def _known_feeds(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        from threat_intelligence.ingestion.sources.feeds import FEEDS

        unknown = sorted(set(value) - set(FEEDS))
        if unknown:
            raise ValueError(f"Unknown feeds in TI_FEEDS: {', '.join(unknown)}")
        return tuple(dict.fromkeys(value))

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
