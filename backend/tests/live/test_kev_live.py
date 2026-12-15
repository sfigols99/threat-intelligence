"""Opt-in check against the real CISA KEV feed. Never runs in CI.

    TI_LIVE_KEV_TESTS=1 uv run pytest tests/live/test_kev_live.py -v
"""

import os
from datetime import UTC, datetime, timedelta

import pytest

from tests.helpers import make_settings
from threat_intelligence.ingestion.connector import SyncWindow
from threat_intelligence.ingestion.sources.kev import create_kev_connector

pytestmark = pytest.mark.skipif(
    os.environ.get("TI_LIVE_KEV_TESTS") != "1",
    reason="live KEV tests are opt-in: set TI_LIVE_KEV_TESTS=1",
)


def test_live_catalog_normalizes() -> None:
    endpoint = os.environ.get("TI_KEV_ENDPOINT", "github")
    connector = create_kev_connector(make_settings(kev_endpoint=endpoint))
    now = datetime.now(UTC)
    try:
        page = connector.fetch_page(SyncWindow(now - timedelta(days=1), now), 0)
    finally:
        connector.close()

    assert page.complete_snapshot
    assert len(page.records) > 1000
    # The published schema is followed: every entry normalizes.
    assert page.failures == ()
    assert all(record.date_added <= now.date() for record in page.records)
