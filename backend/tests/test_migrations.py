"""Migration integrity: models and migrations agree, and migrations are reversible."""

from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Engine, inspect

from tests.helpers import migrate
from threat_intelligence.accounts import models  # noqa: F401  (registers tables)
from threat_intelligence.db import Base
from threat_intelligence.system.migrations import current_heads, expected_heads


def test_database_is_at_single_head(engine: Engine) -> None:
    assert len(expected_heads()) == 1
    with engine.connect() as connection:
        assert current_heads(connection) == expected_heads()


def test_models_match_migrations(engine: Engine) -> None:
    with engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []


def test_downgrade_and_upgrade_roundtrip(engine: Engine) -> None:
    try:
        migrate("base", downgrade=True)
        assert set(inspect(engine).get_table_names()) == {"alembic_version"}
    finally:
        migrate("head")

    assert {"users", "user_sessions"} <= set(inspect(engine).get_table_names())
