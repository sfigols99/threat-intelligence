"""The destructive test fixtures refuse targets that are not dedicated to tests.

These tests use mocked database and Redis clients: they prove that no schema reset,
truncation or flush is attempted against a non-test target, without needing one.
Target identity must match what the drivers would actually connect to, so URLs that
the drivers could resolve differently (query overrides, unusual paths) are refused.
"""

import os
from typing import Any
from unittest.mock import MagicMock, Mock

import pytest
from redis import ConnectionPool
from sqlalchemy import Engine, text

from tests.targets import (
    DATABASE_MARKER,
    REDIS_SENTINEL_KEY,
    UnsafeTestTargetError,
    capture_and_override_application_targets,
    reset_database,
    reset_redis,
    truncate_tables,
)

TEST_DB_NAME = "threat_intelligence_test"
TEST_DB = f"postgresql+psycopg://ti_test:pw@127.0.0.1:55432/{TEST_DB_NAME}"
APP_DB = "postgresql+psycopg://ti:pw@db:5432/threat_intelligence"


class FakeDatabase:
    """Mocks for create_database, engine_factory and migrate, plus a scripted connection.

    ``scalars`` are the results of the connection's scalar queries, in order:
    current_database(), the marker comment, then (when unmarked) the table count.
    """

    def __init__(self, scalars: list[Any]) -> None:
        self.connection = MagicMock()
        self.connection.scalar.side_effect = scalars
        self.connection.dialect.identifier_preparer.quote.side_effect = lambda name: f'"{name}"'
        self.engine = MagicMock(spec=Engine)
        self.engine.connect.return_value.__enter__.return_value = self.connection
        self.engine.begin.return_value.__enter__.return_value = self.connection
        self.create_database = Mock()
        self.engine_factory = Mock(return_value=self.engine)
        self.migrate = Mock()

    def reset(self, url: str = TEST_DB, application_url: str | None = APP_DB) -> Engine:
        return reset_database(
            url,
            application_url,
            create_database=self.create_database,
            engine_factory=self.engine_factory,
            migrate=self.migrate,
        )

    def executed_sql(self) -> list[str]:
        return [str(call.args[0]) for call in self.connection.execute.call_args_list]

    def assert_nothing_attempted(self) -> None:
        self.create_database.assert_not_called()
        self.engine_factory.assert_not_called()
        self.migrate.assert_not_called()
        self.connection.execute.assert_not_called()


class TestDatabaseGuard:
    @pytest.mark.parametrize(
        "url",
        [
            "postgresql+psycopg://ti:pw@db:5432/threat_intelligence",
            "postgresql+psycopg://ti:pw@prod.example.com:5432/customers",
            "postgresql+psycopg://ti:pw@127.0.0.1:5432/test_threat_intelligence",
        ],
    )
    def test_refuses_database_names_without_test_suffix(self, url: str) -> None:
        fake = FakeDatabase(scalars=[])

        with pytest.raises(UnsafeTestTargetError, match="must end with '_test'"):
            fake.reset(url)

        fake.assert_nothing_attempted()

    @pytest.mark.parametrize(
        ("url", "reason"),
        [
            # The query overrides what make_url reports: psycopg would use dbname/port/host.
            (f"{TEST_DB}?dbname=threat_intelligence", "would override"),
            (f"{TEST_DB}?port=5432", "would override"),
            (f"{TEST_DB}?host=prod.example.com", "would override"),
            (f"{TEST_DB}?service=production", "would override"),
            # Host or database left to libpq environment defaults.
            (f"postgresql+psycopg://ti_test:pw@/{TEST_DB_NAME}", "explicitly"),
            ("postgresql+psycopg://ti_test:pw@127.0.0.1:55432/", "explicitly"),
            ("not a database url", "could not be parsed"),
        ],
    )
    def test_refuses_ambiguous_database_urls(self, url: str, reason: str) -> None:
        fake = FakeDatabase(scalars=[])

        with pytest.raises(UnsafeTestTargetError, match=reason):
            fake.reset(url)

        fake.assert_nothing_attempted()

    @pytest.mark.parametrize(
        "application_url",
        [
            TEST_DB,
            # Same server and database, different credentials, driver and loopback spelling.
            f"postgresql://someone:else@localhost:55432/{TEST_DB_NAME}",
            f"postgresql+psycopg://x:y@[::1]:55432/{TEST_DB_NAME}?sslmode=disable",
        ],
    )
    def test_refuses_the_applications_own_database(self, application_url: str) -> None:
        fake = FakeDatabase(scalars=[])

        with pytest.raises(UnsafeTestTargetError, match="application's configured database"):
            fake.reset(application_url=application_url)

        fake.assert_nothing_attempted()

    def test_refuses_when_the_application_url_is_ambiguous(self) -> None:
        fake = FakeDatabase(scalars=[])

        with pytest.raises(UnsafeTestTargetError, match="application database URL"):
            fake.reset(application_url=f"{APP_DB}?dbname={TEST_DB_NAME}")

        fake.assert_nothing_attempted()

    def test_refuses_when_the_connection_reaches_another_database(self) -> None:
        fake = FakeDatabase(scalars=["threat_intelligence"])  # live current_database()

        with pytest.raises(UnsafeTestTargetError, match="reached database 'threat_intelligence'"):
            fake.reset()

        fake.migrate.assert_not_called()
        fake.connection.execute.assert_not_called()
        fake.engine.dispose.assert_called_once()

    def test_refuses_unclaimed_database_that_has_tables(self) -> None:
        fake = FakeDatabase(scalars=[TEST_DB_NAME, None, 3])  # no marker, three tables

        with pytest.raises(UnsafeTestTargetError, match="already contains tables"):
            fake.reset()

        fake.migrate.assert_not_called()
        fake.connection.execute.assert_not_called()  # no marker written
        fake.connection.commit.assert_not_called()
        fake.engine.dispose.assert_called_once()

    def test_claims_empty_database_then_rebuilds_schema(self) -> None:
        fake = FakeDatabase(scalars=[TEST_DB_NAME, None, 0])

        assert fake.reset() is fake.engine

        assert fake.executed_sql() == [
            f"COMMENT ON DATABASE \"{TEST_DB_NAME}\" IS '{DATABASE_MARKER}'"
        ]
        assert [call.args for call in fake.migrate.call_args_list] == [("base",), ("head",)]
        assert fake.migrate.call_args_list[0].kwargs == {"downgrade": True}

    def test_reuses_database_already_claimed_by_the_suite(self) -> None:
        fake = FakeDatabase(scalars=[TEST_DB_NAME, DATABASE_MARKER])

        fake.reset()

        fake.connection.execute.assert_not_called()
        assert fake.migrate.call_count == 2

    @pytest.mark.parametrize(
        ("scalars", "reason"),
        [
            (["threat_intelligence"], "reached database"),
            ([TEST_DB_NAME, None], "not marked as a test database"),
        ],
        ids=["other-database", "unmarked"],
    )
    def test_truncation_requires_the_test_database_and_marker(
        self, scalars: list[Any], reason: str
    ) -> None:
        fake = FakeDatabase(scalars=scalars)

        with pytest.raises(UnsafeTestTargetError, match=reason):
            truncate_tables(fake.engine, TEST_DB_NAME, ["users"])

        fake.connection.execute.assert_not_called()

    def test_truncation_of_claimed_database(self) -> None:
        fake = FakeDatabase(scalars=[TEST_DB_NAME, DATABASE_MARKER])

        truncate_tables(fake.engine, TEST_DB_NAME, ["users", "user_sessions"])

        assert fake.executed_sql() == ['TRUNCATE "users", "user_sessions" RESTART IDENTITY CASCADE']


class TestRedisGuard:
    TEST_REDIS = "redis://:pw@127.0.0.1:56379/0"
    APP_REDIS = "redis://redis:6379/0"

    @staticmethod
    def _client(keys: int = 0, claimed: bool = False, url: str = TEST_REDIS) -> Mock:
        """A mocked client whose connection settings come from redis-py's own URL parsing."""
        client = Mock()
        client.connection_pool.connection_kwargs = ConnectionPool.from_url(url).connection_kwargs
        client.exists.return_value = int(claimed)
        client.dbsize.return_value = keys
        return client

    @staticmethod
    def _assert_nothing_destroyed(client: Mock) -> None:
        client.flushdb.assert_not_called()
        client.set.assert_not_called()

    @pytest.mark.parametrize(
        "application_url",
        [
            "redis://:pw@127.0.0.1:56379/0",
            "redis://localhost:56379",
            "redis://[::1]:56379/0",
            "rediss://other:secret@LOCALHOST:56379/00",
        ],
    )
    def test_refuses_the_applications_own_redis(self, application_url: str) -> None:
        client = self._client()

        with pytest.raises(UnsafeTestTargetError, match="application's"):
            reset_redis(client, self.TEST_REDIS, application_url)

        self._assert_nothing_destroyed(client)

    @pytest.mark.parametrize(
        ("test_url", "application_url"),
        [
            # redis-py gives the db query parameter precedence over the path: both are db 15.
            ("redis://127.0.0.1:6379/0?db=15", "redis://127.0.0.1:6379/15"),
            ("redis://127.0.0.1:6379/15", "redis://127.0.0.1:6379/0?db=15"),
            # redis-py strips every "/" before int(): "/1/5" is db 15.
            ("redis://127.0.0.1:6379/1/5", "redis://127.0.0.1:6379/15"),
            ("redis://127.0.0.1:6379/+15", "redis://127.0.0.1:6379/15"),
            ("redis://127.0.0.1:6379/ 15", "redis://127.0.0.1:6379/15"),
            # Host and port from the query apply when the authority omits them.
            ("redis://:pw@/0?host=10.0.0.5&port=6380", "redis://10.0.0.5:6380/0"),
            ("unix:///run/redis.sock?db=2", "unix:///run/redis.sock?db=2"),
        ],
    )
    def test_refuses_urls_that_redis_py_could_resolve_to_the_application(
        self, test_url: str, application_url: str
    ) -> None:
        client = self._client(keys=0, claimed=True, url=test_url)

        with pytest.raises(UnsafeTestTargetError, match="Refusing"):
            reset_redis(client, test_url, application_url)

        self._assert_nothing_destroyed(client)

    @pytest.mark.parametrize(
        "url", ["http://127.0.0.1:6379/0", "redis://127.0.0.1:6379/abc", "redis://h:port/0"]
    )
    def test_refuses_unparseable_or_non_numeric_targets(self, url: str) -> None:
        client = self._client()

        with pytest.raises(UnsafeTestTargetError, match="Refusing"):
            reset_redis(client, url, self.APP_REDIS)

        self._assert_nothing_destroyed(client)

    def test_refuses_a_client_configured_for_another_target(self) -> None:
        # The URL is validated as db 0, but the client actually points at db 15.
        client = self._client(url="redis://:pw@127.0.0.1:56379/15")

        with pytest.raises(UnsafeTestTargetError, match="client is not configured"):
            reset_redis(client, self.TEST_REDIS, self.APP_REDIS)

        self._assert_nothing_destroyed(client)
        client.exists.assert_not_called()

    def test_refuses_unclaimed_redis_with_data(self) -> None:
        client = self._client(keys=42, claimed=False)

        with pytest.raises(UnsafeTestTargetError, match="contains keys"):
            reset_redis(client, self.TEST_REDIS, self.APP_REDIS)

        self._assert_nothing_destroyed(client)

    @pytest.mark.parametrize(("keys", "claimed"), [(0, False), (7, True)])
    def test_flushes_empty_or_claimed_redis(self, keys: int, claimed: bool) -> None:
        client = self._client(keys=keys, claimed=claimed)

        reset_redis(client, self.TEST_REDIS, self.APP_REDIS)

        client.flushdb.assert_called_once()
        client.set.assert_called_once_with(REDIS_SENTINEL_KEY, "1")

    @pytest.mark.parametrize(
        ("test_url", "application_url"),
        [
            ("redis://127.0.0.1:6379/15", "redis://127.0.0.1:6379/0"),
            ("redis://127.0.0.1:6379/15/", "redis://127.0.0.1:6379"),
            ("redis://127.0.0.1:6380/0", "redis://127.0.0.1:6379/0"),
            ("unix:///run/test-redis.sock", "unix:///run/redis.sock"),
        ],
    )
    def test_distinct_effective_targets_are_allowed(
        self, test_url: str, application_url: str
    ) -> None:
        client = self._client(url=test_url)

        reset_redis(client, test_url, application_url)

        client.flushdb.assert_called_once()


def test_application_targets_are_captured_before_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TI_DATABASE_URL", APP_DB)
    monkeypatch.setenv("TI_REDIS_URL", "redis://redis:6379/0")

    original = capture_and_override_application_targets(TEST_DB, "redis://127.0.0.1:56379/0")

    assert original.database_url == APP_DB
    assert original.redis_url == "redis://redis:6379/0"
    assert os.environ["TI_DATABASE_URL"] == TEST_DB


def test_real_test_database_carries_the_marker(engine: Engine) -> None:
    with engine.connect() as connection:
        marker = connection.scalar(
            text(
                "SELECT shobj_description(oid, 'pg_database') FROM pg_database "
                "WHERE datname = current_database()"
            )
        )

    assert marker == DATABASE_MARKER
