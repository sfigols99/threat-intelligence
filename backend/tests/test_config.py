"""Settings parsing and validation."""

import pytest
from pydantic import ValidationError

from threat_intelligence.config import Settings, get_settings

BASE = {"database_url": "postgresql+psycopg://u:secret@db/x", "redis_url": "redis://redis:6379/0"}


def test_defaults_are_secure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TI_ENVIRONMENT", raising=False)

    settings = Settings.model_validate(BASE)

    assert settings.session_cookie_secure is True
    assert settings.registration_enabled is False
    assert settings.trusted_origins == ()
    assert settings.environment == "development"
    # No outbound requests to intelligence sources unless explicitly enabled.
    assert settings.nvd_enabled is False
    assert settings.nvd_api_key is None


def test_secrets_are_hidden_from_repr() -> None:
    settings = Settings.model_validate(BASE)

    assert "secret" not in repr(settings)
    assert "secret" not in str(settings.model_dump())


def test_trusted_origins_from_comma_separated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TI_TRUSTED_ORIGINS", " http://localhost:3000 , HTTPS://Example.com/ ,")

    settings = Settings.model_validate(BASE)

    assert settings.trusted_origins == ("http://localhost:3000", "https://example.com")


@pytest.mark.parametrize(
    "origin",
    ["localhost:3000", "ftp://example.com", "https://example.com/path", "https://", "*"],
)
def test_rejects_invalid_trusted_origins(origin: str) -> None:
    with pytest.raises(ValidationError, match="trusted origin"):
        Settings.model_validate({**BASE, "trusted_origins": origin})


def test_production_requires_secure_cookies() -> None:
    with pytest.raises(ValidationError, match="TI_SESSION_COOKIE_SECURE"):
        Settings.model_validate(
            {**BASE, "environment": "production", "session_cookie_secure": False}
        )


def test_required_values_must_be_provided(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TI_DATABASE_URL", raising=False)
    monkeypatch.delenv("TI_REDIS_URL", raising=False)

    with pytest.raises(ValidationError) as excinfo:
        Settings()

    assert {error["loc"][0] for error in excinfo.value.errors()} == {"database_url", "redis_url"}


def test_nvd_api_key_is_optional_and_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TI_NVD_API_KEY", "   ")
    assert Settings.model_validate(BASE).nvd_api_key is None

    monkeypatch.setenv("TI_NVD_API_KEY", "nvd-secret-key")
    settings = Settings.model_validate(BASE)

    assert settings.nvd_api_key is not None
    assert settings.nvd_api_key.get_secret_value() == "nvd-secret-key"
    assert "nvd-secret-key" not in repr(settings)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("session_ttl_hours", 0),
        ("session_ttl_hours", 24 * 31),
        ("log_level", "TRACE"),
        ("nvd_sync_interval_minutes", 119),
        ("nvd_initial_sync_days", 0),
        ("nvd_results_per_page", 2001),
        ("nvd_request_timeout_seconds", 0),
        ("nvd_max_attempts", 11),
        ("ingestion_run_budget_seconds", 3000),
    ],
)
def test_rejects_out_of_range_values(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({**BASE, field: value})


def test_get_settings_reads_environment_once(monkeypatch: pytest.MonkeyPatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("TI_LOG_LEVEL", "WARNING")
    try:
        assert get_settings().log_level == "WARNING"
        monkeypatch.setenv("TI_LOG_LEVEL", "DEBUG")
        assert get_settings().log_level == "WARNING"
    finally:
        get_settings.cache_clear()
