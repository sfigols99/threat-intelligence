"""Alembic environment: runs migrations against the configured database."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import NullPool, create_engine

from threat_intelligence.accounts import models as _account_models  # noqa: F401  (registers tables)
from threat_intelligence.config import get_settings
from threat_intelligence.db import Base
from threat_intelligence.exploitation import models as _exploitation_models  # noqa: F401
from threat_intelligence.ingestion import models as _ingestion_models  # noqa: F401
from threat_intelligence.intelligence import models as _intelligence_models  # noqa: F401
from threat_intelligence.vulnerabilities import models as _vulnerability_models  # noqa: F401
from threat_intelligence.watchlists import models as _watchlist_models  # noqa: F401

config = context.config
target_metadata = Base.metadata

# CLI runs (alembic.ini present) log progress; programmatic runs keep the caller's logging.
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)


def _database_url() -> str:
    configured = config.get_main_option("sqlalchemy.url")
    return configured or get_settings().database_url.get_secret_value()


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(), target_metadata=target_metadata, literal_binds=True, compare_type=True
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(
        _database_url(), poolclass=NullPool, connect_args={"connect_timeout": 10}
    )
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection, target_metadata=target_metadata, compare_type=True
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
