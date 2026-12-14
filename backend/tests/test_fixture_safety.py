"""The destructive test fixtures refuse targets that are not dedicated to tests.

These tests use mocked database and Redis clients: they prove that no schema reset,
truncation or flush is attempted against a non-test target, without needing one.
"""

import os
from typing import Any
from unittest.mock import MagicMock, Mock

import pytest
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

TEST_DB = "postgresql+psycopg://ti_test:pw@127.0.0.1:55432/threat_intelligence_test"
APP_DB = "postgresql+psycopg://ti:pw@db:5432/threat_intelligence"


class FakeDatabase:
    """Mocks for create_database, engine_factory and migrate, plus a scripted connection."""

    def __init__(self, scalars: list[Any]) -> None:
        self.connection = MagicMock()
        self.connection.scalar.side_effect = scalars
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


class TestDatabaseGuard:
    @pytest.mark.parametrize(
        "url",
        [
            "postgresql+psycopg://ti:pw@db:5432/threat_intelligence",
            "postgresql+psycopg://ti:pw@prod.example.com:5432/customers",
            "postgresql+psycopg://ti:pw@127.0.0.1:5432/test_threat_intelligence",
            "postgresql+psycopg://ti:pw@127.0.0.1:5432/",
        ],
    )
    def test_refuses_database_names_without_test_suffix(self, url: str) -> None:
        fake = FakeDatabase(scalars=[])

        with pytest.raises(UnsafeTestTargetError, match="must end with '_test'"):
            fake.reset(url)

        fake.create_database.assert_not_called()
        fake.engine_factory.assert_not_called()
        fake.migrate.assert_not_called()

    @pytest.mark.parametrize(
        "application_url",
        [
            TEST_DB,
            # Same server and database, different credentials, driver and loopback spelling.
            "postgresql://someone:else@localhost:55432/threat_intelligence_test",
        ],
    )
    def test_refuses_the_applications_own_database(self, application_url: str) -> None:
        fake = FakeDatabase(scalars=[])

        with pytest.raises(UnsafeTestTargetError, match="application's configured database"):
            fake.reset(application_url=application_url)

        fake.engine_factory.assert_not_called()
        fake.migrate.assert_not_called()

    def test_refuses_unclaimed_database_that_has_tables(self) -> None:
        fake = FakeDatabase(scalars=[None, 3])  # no marker, three tables

        with pytest.raises(UnsafeTestTargetError, match="already contains tables"):
            fake.reset()

        fake.migrate.assert_not_called()
        fake.connection.execute.assert_not_called()  # no marker written
        fake.connection.commit.assert_not_called()
        fake.engine.dispose.assert_called_once()

    def test_claims_empty_database_then_rebuilds_schema(self) -> None:
        fake = FakeDatabase(scalars=[None, 0, "threat_intelligence_test"])

        assert fake.reset() is fake.engine

        assert any("COMMENT ON DATABASE" in sql for sql in fake.executed_sql())
        assert [call.args for call in fake.migrate.call_args_list] == [("base",), ("head",)]
        assert fake.migrate.call_args_list[0].kwargs == {"downgrade": True}

    def test_reuses_database_already_claimed_by_the_suite(self) -> None:
        fake = FakeDatabase(scalars=[DATABASE_MARKER])

        fake.reset()

        fake.connection.execute.assert_not_called()
        assert fake.migrate.call_count == 2

    def test_truncation_requires_the_marker(self) -> None:
        fake = FakeDatabase(scalars=[None])

        with pytest.raises(UnsafeTestTargetError, match="truncate tables"):
            truncate_tables(fake.engine, ["users"])

        fake.connection.execute.assert_not_called()

    def test_truncation_of_claimed_database(self) -> None:
        fake = FakeDatabase(scalars=[DATABASE_MARKER])
        fake.connection.dialect.identifier_preparer.quote.side_effect = lambda name: f'"{name}"'

        truncate_tables(fake.engine, ["users", "user_sessions"])

        assert fake.executed_sql() == ['TRUNCATE "users", "user_sessions" RESTART IDENTITY CASCADE']


class TestRedisGuard:
    TEST_REDIS = "redis://:pw@127.0.0.1:56379/0"

    @staticmethod
    def _client(keys: int, claimed: bool) -> Mock:
        client = Mock()
        client.exists.return_value = int(claimed)
        client.dbsize.return_value = keys
        return client

    @pytest.mark.parametrize(
        "application_url",
        ["redis://:pw@127.0.0.1:56379/0", "redis://localhost:56379", "redis://[::1]:56379/0"],
    )
    def test_refuses_the_applications_own_redis(self, application_url: str) -> None:
        client = self._client(keys=0, claimed=False)

        with pytest.raises(UnsafeTestTargetError, match="application's"):
            reset_redis(client, self.TEST_REDIS, application_url)

        assert client.method_calls == []

    def test_refuses_unclaimed_redis_with_data(self) -> None:
        client = self._client(keys=42, claimed=False)

        with pytest.raises(UnsafeTestTargetError, match="contains keys"):
            reset_redis(client, self.TEST_REDIS, "redis://redis:6379/0")

        client.flushdb.assert_not_called()
        client.set.assert_not_called()

    @pytest.mark.parametrize(("keys", "claimed"), [(0, False), (7, True)])
    def test_flushes_empty_or_claimed_redis(self, keys: int, claimed: bool) -> None:
        client = self._client(keys=keys, claimed=claimed)

        reset_redis(client, self.TEST_REDIS, "redis://redis:6379/0")

        client.flushdb.assert_called_once()
        client.set.assert_called_once_with(REDIS_SENTINEL_KEY, "1")

    def test_different_redis_database_index_is_not_the_application(self) -> None:
        client = self._client(keys=0, claimed=False)

        reset_redis(client, "redis://127.0.0.1:6379/15", "redis://127.0.0.1:6379/0")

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
