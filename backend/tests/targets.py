"""Fail-closed safety checks for the destructive test fixtures.

The suite downgrades the test database schema, truncates tables and flushes Redis.
Every one of those operations goes through this module, which refuses to act unless
the target is demonstrably dedicated to tests.

Target identity is derived with the drivers' own URL parsing (SQLAlchemy's psycopg
dialect and ``redis.connection.parse_url``), never with a separate hand-written
parser, and configurations the drivers could resolve differently from how they read
are refused:

* PostgreSQL: the URL names an explicit host and database and has no query parameters
  that override them; the database name ends in ``_test``; it is not the application's
  configured database; and on the live connection ``current_database()`` is that name
  and the database is either empty or already carries the suite's marker comment.
* Redis: the URL selects the database only through a plain numeric path, with no query
  parameters that override host, port, socket or database; it is not the application's
  Redis database; the client is configured for exactly that target; and the database is
  either empty or already holds the suite's sentinel key.

Error messages name databases but never print URLs, which may contain credentials.
"""

import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import parse_qs, urlsplit

from redis.connection import parse_url as parse_redis_url
from sqlalchemy import Connection, Engine, make_url, text
from sqlalchemy.exc import ArgumentError, NoSuchModuleError

DATABASE_MARKER = "threat-intelligence disposable test database"
REDIS_SENTINEL_KEY = "ti:test-suite:claimed"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104

# libpq/psycopg connection parameters that select a different server or database.
_DATABASE_IDENTITY_PARAMETERS = frozenset(
    {"dbname", "database", "host", "hostaddr", "port", "service", "servicefile"}
)
# redis-py query parameters that select a different server, socket or database.
_REDIS_IDENTITY_PARAMETERS = frozenset({"db", "host", "port", "path", "unix_socket_path"})
_REDIS_DEFAULT_HOST = "localhost"
_REDIS_DEFAULT_PORT = 6379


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


def _normalize_host(host: object) -> str:
    value = str(host or "").strip().lower().strip("[]")
    return "loopback" if value in _LOOPBACK_HOSTS else value


# --- PostgreSQL ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DatabaseTarget:
    host: str
    port: int
    database: str


def database_target(url: str, role: str = "test") -> DatabaseTarget:
    """Resolve the server and database psycopg would connect to; refuse ambiguity."""
    try:
        parsed = make_url(url)
        _args, params = parsed.get_dialect()().create_connect_args(parsed)
    except (ArgumentError, NoSuchModuleError, ValueError):
        raise UnsafeTestTargetError(
            f"Refusing to use the {role} database URL: it could not be parsed."
        ) from None
    overridden = sorted(_DATABASE_IDENTITY_PARAMETERS & {key.lower() for key in parsed.query})
    if overridden:
        raise UnsafeTestTargetError(
            f"Refusing to use the {role} database URL: query parameters {overridden} would "
            "override the host or database. Put them in the URL authority and path."
        )
    database = params.get("dbname") or params.get("database")
    host = params.get("host")
    if not database or not host:
        raise UnsafeTestTargetError(
            f"Refusing to use the {role} database URL: it must name the host and database "
            "explicitly (libpq environment defaults are not accepted)."
        )
    try:
        port = int(params.get("port") or 5432)
    except (TypeError, ValueError):
        raise UnsafeTestTargetError(
            f"Refusing to use the {role} database URL: the port is not a number."
        ) from None
    return DatabaseTarget(host=_normalize_host(host), port=port, database=str(database))


def validate_database_url(url: str, application_url: str | None) -> DatabaseTarget:
    target = database_target(url)
    if not target.database.endswith("_test"):
        raise UnsafeTestTargetError(
            f"Refusing to use database {target.database!r} for tests: the name must end "
            "with '_test'."
        )
    if application_url and database_target(application_url, "application") == target:
        raise UnsafeTestTargetError(
            f"Refusing to use database {target.database!r} for tests: it is the application's "
            "configured database (TI_DATABASE_URL)."
        )
    return target


def _require_connected_database(connection: Connection, expected_database: str) -> None:
    actual = connection.scalar(text("SELECT current_database()"))
    if actual != expected_database:
        raise UnsafeTestTargetError(
            f"Refusing to continue: the connection reached database {actual!r}, not the "
            f"validated test database {expected_database!r}."
        )


def _database_marker(connection: Connection) -> str | None:
    marker: str | None = connection.scalar(
        text(
            "SELECT shobj_description(oid, 'pg_database') FROM pg_database "
            "WHERE datname = current_database()"
        )
    )
    return marker


def claim_database(connection: Connection, expected_database: str) -> None:
    """Mark an empty database as owned by the suite; refuse an unmarked non-empty one."""
    _require_connected_database(connection, expected_database)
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
    quoted = connection.dialect.identifier_preparer.quote(expected_database)
    connection.execute(text(f"COMMENT ON DATABASE {quoted} IS '{DATABASE_MARKER}'"))
    connection.commit()


def require_claimed_database(connection: Connection, expected_database: str, action: str) -> None:
    _require_connected_database(connection, expected_database)
    if _database_marker(connection) != DATABASE_MARKER:
        raise UnsafeTestTargetError(
            f"Refusing to {action}: the database is not marked as a test database."
        )


def reset_database(
    url: str,
    application_url: str | None,
    *,
    create_database: Callable[[str], None],
    engine_factory: Callable[[str], Engine],
    migrate: Callable[..., None],
) -> Engine:
    """Validate and claim the test database, then rebuild its schema from scratch."""
    target = validate_database_url(url, application_url)
    create_database(url)
    engine = engine_factory(url)
    try:
        with engine.connect() as connection:
            claim_database(connection, target.database)
        migrate("base", downgrade=True)
        migrate("head")
    except BaseException:
        engine.dispose()
        raise
    return engine


def truncate_tables(engine: Engine, expected_database: str, tables: Sequence[str]) -> None:
    """Empty the given tables, re-checking database and marker in the same transaction."""
    with engine.begin() as connection:
        require_claimed_database(connection, expected_database, "truncate tables")
        quoted = ", ".join(connection.dialect.identifier_preparer.quote(t) for t in tables)
        connection.execute(text(f"TRUNCATE {quoted} RESTART IDENTITY CASCADE"))


# --- Redis --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RedisTarget:
    """Effective Redis endpoint: ("tcp", host, port) or ("unix", socket path, None)."""

    transport: str
    address: str
    port: int | None
    db: int


class _ConnectionPoolLike(Protocol):
    @property
    def connection_kwargs(self) -> Mapping[str, Any]: ...


class RedisLike(Protocol):
    @property
    def connection_pool(self) -> _ConnectionPoolLike: ...
    def exists(self, *names: str) -> int: ...
    def dbsize(self) -> int: ...
    def flushdb(self) -> object: ...
    def set(self, name: str, value: str) -> object: ...


def _redis_target_from_kwargs(kwargs: Mapping[str, Any], role: str) -> RedisTarget:
    """Build the target from redis-py connection keyword arguments, applying its defaults."""
    db = kwargs.get("db", 0)
    if isinstance(db, bool) or not isinstance(db, int):
        raise UnsafeTestTargetError(
            f"Refusing to use {role} Redis: the database index could not be determined."
        )
    if kwargs.get("path"):
        return RedisTarget("unix", str(kwargs["path"]), None, db)
    try:
        port = int(kwargs.get("port") or _REDIS_DEFAULT_PORT)
    except (TypeError, ValueError):
        raise UnsafeTestTargetError(
            f"Refusing to use {role} Redis: the port is not a number."
        ) from None
    host = _normalize_host(kwargs.get("host") or _REDIS_DEFAULT_HOST)
    return RedisTarget("tcp", host, port, db)


def redis_target(url: str, role: str = "test") -> RedisTarget:
    """Resolve the endpoint and database redis-py would use; refuse ambiguous URLs."""
    try:
        # The parser behind Redis.from_url (untyped upstream).
        kwargs: dict[str, Any] = parse_redis_url(url)  # type: ignore[no-untyped-call]
    except ValueError:
        raise UnsafeTestTargetError(
            f"Refusing to use {role} Redis: the URL could not be parsed."
        ) from None
    parts = urlsplit(url)
    overridden = sorted(_REDIS_IDENTITY_PARAMETERS & set(parse_qs(parts.query)))
    if overridden:
        raise UnsafeTestTargetError(
            f"Refusing to use {role} Redis: query parameters {overridden} would override the "
            "endpoint or database. Use redis://host:port/<database number> instead."
        )
    path = parts.path.strip("/")
    if parts.scheme.lower() in {"redis", "rediss"} and path and not re.fullmatch(r"[0-9]+", path):
        raise UnsafeTestTargetError(
            f"Refusing to use {role} Redis: the database path must be a plain number."
        )
    return _redis_target_from_kwargs(kwargs, role)


def validate_redis_url(url: str, application_url: str | None) -> RedisTarget:
    target = redis_target(url)
    if application_url and redis_target(application_url, "application") == target:
        raise UnsafeTestTargetError(
            "Refusing to use Redis for tests: TI_TEST_REDIS_URL resolves to the application's "
            "configured Redis database (TI_REDIS_URL)."
        )
    return target


def reset_redis(client: RedisLike, url: str, application_url: str | None) -> None:
    """Flush the test Redis database only if it is empty or already claimed by the suite."""
    target = validate_redis_url(url, application_url)
    configured = _redis_target_from_kwargs(client.connection_pool.connection_kwargs, "test")
    if configured != target:
        raise UnsafeTestTargetError(
            "Refusing to flush Redis: the client is not configured for the validated test target."
        )
    if not client.exists(REDIS_SENTINEL_KEY) and client.dbsize() > 0:
        raise UnsafeTestTargetError(
            "Refusing to flush Redis: the database contains keys but was not claimed by the "
            "test suite. Use the disposable test services (`make test-services`)."
        )
    client.flushdb()
    client.set(REDIS_SENTINEL_KEY, "1")
