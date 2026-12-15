"""Opt-in check of the verified intelligence feeds against the real sites. Never runs in CI.

    TI_LIVE_FEED_TESTS=1 uv run pytest tests/live/test_feeds_live.py -v
"""

import os
from datetime import UTC, datetime, timedelta

import pytest

from threat_intelligence.ingestion.connector import SyncWindow
from threat_intelligence.ingestion.sources.feeds import FEEDS, create_feed_connector

pytestmark = pytest.mark.skipif(
    os.environ.get("TI_LIVE_FEED_TESTS") != "1",
    reason="live feed tests are opt-in: set TI_LIVE_FEED_TESTS=1",
)


@pytest.mark.parametrize("key", sorted(key for key, feed in FEEDS.items() if feed.verified))
def test_verified_feed_parses(key: str) -> None:
    feed = FEEDS[key]
    connector = create_feed_connector(feed)
    now = datetime.now(UTC)
    try:
        page = connector.fetch_page(SyncWindow(now - timedelta(days=1), now), 0)
    finally:
        connector.close()

    assert len(page.records) > 0
    assert page.failures == ()
    for record in page.records:
        assert record.url.startswith("https://")
        if feed.content_policy == "metadata":
            assert record.summary is None
