"""Structured logging output and request access logs."""

import json
import logging
import sys

import pytest
from fastapi.testclient import TestClient

from tests.helpers import PASSWORD, register
from threat_intelligence.logging_config import JsonFormatter, configure_logging, request_id_var


def _record(message: str, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord("test.logger", logging.INFO, __file__, 1, message, None, None)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_json_formatter_emits_structured_fields() -> None:
    token = request_id_var.set("req-1")
    try:
        line = JsonFormatter().format(_record("hello %s", status_code=200))
    finally:
        request_id_var.reset(token)

    payload = json.loads(line)
    assert payload["message"] == "hello %s"
    assert payload["level"] == "INFO"
    assert payload["logger"] == "test.logger"
    assert payload["request_id"] == "req-1"
    assert payload["status_code"] == 200
    assert payload["timestamp"].endswith("+00:00")


def test_json_formatter_includes_exceptions() -> None:
    try:
        raise ValueError("boom")
    except ValueError:
        record = _record("failed")
        record.exc_info = sys.exc_info()

    payload = json.loads(JsonFormatter().format(record))

    assert "ValueError: boom" in payload["exception"]


def test_configure_logging_routes_uvicorn_to_root() -> None:
    configure_logging("WARNING", "json")
    try:
        root = logging.getLogger()
        assert root.level == logging.WARNING
        assert isinstance(root.handlers[0].formatter, JsonFormatter)
        assert logging.getLogger("uvicorn.error").propagate is True
        assert logging.getLogger("uvicorn.access").propagate is False
    finally:
        configure_logging("INFO", "console")


def test_access_log_omits_query_string_and_credentials(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="threat_intelligence.access"):
        client.get("/health/live?token=super-secret-value")
        register(client, "alice@example.com")

    # Only application loggers matter; the test client logs its own request URLs.
    app_records = [r for r in caplog.records if r.name.startswith("threat_intelligence")]
    access = [r for r in app_records if r.name == "threat_intelligence.access"]
    assert [r.__dict__["path"] for r in access] == ["/health/live", "/api/v1/auth/register"]
    assert access[0].__dict__["status_code"] == 200
    assert access[0].__dict__["method"] == "GET"
    rendered = "\n".join(JsonFormatter().format(r) for r in app_records)
    assert "super-secret-value" not in rendered
    assert PASSWORD not in rendered
