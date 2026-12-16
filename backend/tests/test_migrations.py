"""Migration integrity: models and migrations agree, and migrations are reversible."""

from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Engine, inspect

from tests.helpers import migrate
from threat_intelligence.accounts import models  # noqa: F401  (registers tables)
from threat_intelligence.db import Base
from threat_intelligence.exploitation import models as _exploitation_models  # noqa: F401
from threat_intelligence.ingestion import models as _ingestion_models  # noqa: F401
from threat_intelligence.intelligence import models as _intelligence_models  # noqa: F401
from threat_intelligence.system.migrations import current_heads, expected_heads
from threat_intelligence.vulnerabilities import models as _vulnerability_models  # noqa: F401
from threat_intelligence.watchlists import models as _watchlist_models  # noqa: F401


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

    assert {
        "users",
        "user_sessions",
        "vulnerabilities",
        "vulnerability_source_records",
        "vulnerability_cvss_metrics",
        "vulnerability_weaknesses",
        "vulnerability_references",
        "vulnerability_affected_products",
        "ingestion_runs",
        "ingestion_source_states",
        "kev_entries",
        "epss_scores",
        "watchlist_entries",
        "intelligence_items",
    } <= set(inspect(engine).get_table_names())


def test_search_backfill_matches_the_store(engine: Engine) -> None:
    """Migration 0003 recomputes search documents exactly as the store builds them."""
    from datetime import UTC, datetime

    from sqlalchemy import text

    from tests.ingestion_helpers import fixture_item, make_item
    from threat_intelligence.db import create_session_factory
    from threat_intelligence.ingestion.sources.nvd import normalize_item
    from threat_intelligence.vulnerabilities.store import upsert_source_vulnerability

    with create_session_factory(engine)() as db:
        for item in (fixture_item("cve_full"), make_item("CVE-2099-4242")):
            upsert_source_vulnerability(db, normalize_item(item), datetime(2099, 1, 1, tzinfo=UTC))
        db.commit()

    def vectors() -> dict[str, str]:
        with engine.connect() as connection:
            rows = connection.execute(
                text("SELECT canonical_id, search_vector::text FROM vulnerabilities")
            )
            return {str(row[0]): str(row[1]) for row in rows}

    stored = vectors()
    assert "widget" in stored["CVE-2099-0001"]
    # The platform-only (vulnerable = false) product is not a search term.
    assert "example_os" not in stored["CVE-2099-0001"].replace(" ", "_")
    try:
        migrate("0002", downgrade=True)
        assert vectors() != stored
    finally:
        migrate("head")
    assert vectors() == stored


def test_target_software_backfill_matches_the_parser(engine: Engine) -> None:
    """Migration 0005 derives target_software from stored CPEs like the connector does."""
    from datetime import UTC, datetime

    from sqlalchemy import text

    from tests.watchlist_helpers import cpe_match, item_with_products
    from threat_intelligence.db import create_session_factory
    from threat_intelligence.ingestion.sources.nvd import normalize_item
    from threat_intelligence.vulnerabilities.store import upsert_source_vulnerability

    item = item_with_products(
        "CVE-2099-4300",
        [
            cpe_match("cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*"),
            cpe_match("cpe:2.3:a:example:a\\:b:*:*:*:*:*:wordpress:*:*"),
            cpe_match("cpe:2.3:a:example:plain:*:*:*:*:*:*:*:*"),
            cpe_match("cpe:2.3:a:example:na:*:*:*:*:*:-:*:*"),
        ],
    )
    with create_session_factory(engine)() as db:
        upsert_source_vulnerability(db, normalize_item(item), datetime(2099, 1, 1, tzinfo=UTC))
        db.commit()

    def values() -> list[tuple[str, str | None]]:
        with engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT cpe, target_software FROM vulnerability_affected_products"
                    " ORDER BY position"
                )
            )
            return [(str(row[0]), row[1]) for row in rows]

    stored = values()
    assert [value for _, value in stored] == ["node.js", "wordpress", None, None]
    try:
        migrate("0004", downgrade=True)
    finally:
        migrate("head")
    assert values() == stored
