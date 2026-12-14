"""Fail-closed safety checks for the destructive test fixtures.

The suite downgrades the test database schema, truncates tables and flushes Redis.
Every one of those operations goes through this module, which refuses to act unless
the target is demonstrably dedicated to tests:

* PostgreSQL: the database name ends in ``_test``, it is not the application's
  configured database, and it is either empty or already carries the suite's marker
  comment (written when the suite first claims an empty database).
* Redis: the URL is not the application's configured Redis database, and the
  database is either empty or already holds the suite's sentinel key.

Error messages name databases but never print URLs, which may contain credentials.
"""

import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from sqlalchemy import Connection, Engine, make_url, text

DATABASE_MARKER = "threat-intelligence disposable test database"
REDIS_SENTINEL_KEY = "ti:test-suite:claimed"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class UnsafeTestTargetError(RuntimeError):
    """Raised instead of running a destructive operation against a non-test target."""


@dataclass(frozen=True, slots=True)
class ApplicationTargets:
    """The application's configured URLs, captured before tests override them."""

    database_url: str | None
    redis_url: str | None


def capture_and_override_application_targets(
    database_url: str, redis_url: str
) -> ApplicationTargets:
    """Remember the application's URLs, then point this process at the test targets.

    Modules that read settings at import time (the Celery app) must see the test values,
    but the originals are still needed to refuse a test target that is the application's.
    """
    original = ApplicationTargets(
        database_url=os.environ.get("TI_DATABASE_URL"), redis_url=os.environ.get("TI_REDIS_URL")
    )
    os.environ["TI_DATABASE_URL"] = database_url
    os.environ["TI_REDIS_URL"] = redis_url
    os.environ["TI_ENVIRONMENT"] = "test"
    return original


def _normalize_host(host: str | None) -> str:
    host = (host or "").lower()
    return "loopback" if host in _LOOPBACK_HOSTS else host


# --- PostgreSQL ---------------------------------------------------------------


def _database_identity(url: str) -> tuple[str, int, str | None]:
    parsed = make_url(url)
    return _normalize_host(parsed.host), parsed.port or 5432, parsed.database


def validate_database_url(url: str, application_url: str | None) -> None:
    database = make_url(url).database or ""
    if not database.endswith("_test"):
        raise UnsafeTestTargetError(
            f"Refusing to use database {database!r} for tests: the name must end with '_test'."
        )
    if application_url and _database_identity(url) == _database_identity(application_url):
        raise UnsafeTestTargetError(
            f"Refusing to use database {database!r} for tests: it is the application's "
            "configured database (TI_DATABASE_URL)."
        )


def _database_marker(connection: Connection) -> str | None:
    marker: str | None = connection.scalar(
        text(
            "SELECT shobj_description(oid, 'pg_database') FROM pg_database "
            "WHERE datname = current_database()"
        )
    )
    return marker


def claim_database(connection: Connection) -> None:
    """Mark an empty database as owned by the suite; refuse an unmarked non-empty one."""
    if _database_marker(connection) == DATABASE_MARKER:
        return
    table_count = connection.scalar(
        text(
            "SELECT count(*) FROM pg_catalog.pg_tables "
            "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
        )
    )
    if table_count:
        raise UnsafeTestTargetError(
            "Refusing to modify the test database: it already contains tables but was not "
            "created by the test suite. Use the disposable test services (`make test-services`) "
            "or drop the database first."
        )
    name = connection.scalar(text("SELECT current_database()"))
    quoted = connection.dialect.identifier_preparer.quote(str(name))
    connection.execute(text(f"COMMENT ON DATABASE {quoted} IS '{DATABASE_MARKER}'"))
    connection.commit()


def reset_database(
    url: str,
    application_url: str | None,
    *,
    create_database: Callable[[str], None],
    engine_factory: Callable[[str], Engine],
    migrate: Callable[..., None],
) -> Engine:
    """Validate and claim the test database, then rebuild its schema from scratch."""
    validate_database_url(url, application_url)
    create_database(url)
    engine = engine_factory(url)
    try:
        with engine.connect() as connection:
            claim_database(connection)
        migrate("base", downgrade=True)
        migrate("head")
    except BaseException:
        engine.dispose()
        raise
    return engine


def require_claimed_database(connection: Connection, action: str) -> None:
    if _database_marker(connection) != DATABASE_MARKER:
        raise UnsafeTestTargetError(
            f"Refusing to {action}: the database is not marked as a test database."
        )


def truncate_tables(engine: Engine, tables: Sequence[str]) -> None:
    """Empty the given tables, re-checking the suite's marker in the same transaction."""
    with engine.begin() as connection:
        require_claimed_database(connection, "truncate tables")
        quoted = ", ".join(connection.dialect.identifier_preparer.quote(t) for t in tables)
        connection.execute(text(f"TRUNCATE {quoted} RESTART IDENTITY CASCADE"))


# --- Redis --------------------------------------------------------------------


class RedisLike(Protocol):
    def exists(self, *names: str) -> int: ...
    def dbsize(self) -> int: ...
    def flushdb(self) -> object: ...
    def set(self, name: str, value: str) -> object: ...


def _redis_identity(url: str) -> tuple[str, int, int]:
    parts = urlsplit(url)
    path = parts.path.lstrip("/")
    return _normalize_host(parts.hostname), parts.port or 6379, int(path) if path.isdigit() else 0


def validate_redis_url(url: str, application_url: str | None) -> None:
    if application_url and _redis_identity(url) == _redis_identity(application_url):
        raise UnsafeTestTargetError(
            "Refusing to use Redis for tests: TI_TEST_REDIS_URL is the application's "
            "configured Redis database (TI_REDIS_URL)."
        )


def reset_redis(client: RedisLike, url: str, application_url: str | None) -> None:
    """Flush the test Redis database only if it is empty or already claimed by the suite."""
    validate_redis_url(url, application_url)
    if not client.exists(REDIS_SENTINEL_KEY) and client.dbsize() > 0:
        raise UnsafeTestTargetError(
            "Refusing to flush Redis: the database contains keys but was not claimed by the "
            "test suite. Use the disposable test services (`make test-services`)."
        )
    client.flushdb()
    client.set(REDIS_SENTINEL_KEY, "1")
