"""Opt-in checks against the real NVD CVE API 2.0.

Skipped unless ``TI_LIVE_NVD_TESTS=1``. They need outbound HTTPS access to
services.nvd.nist.gov, make at most two requests (well within the public rate limit)
and need no credentials. ``TI_NVD_API_KEY`` is used if set. They never run in CI.
"""

import os
from datetime import UTC, datetime, timedelta

import pytest

from tests.helpers import make_settings
from threat_intelligence.ingestion.connector import SyncWindow
from threat_intelligence.ingestion.sources.nvd import create_nvd_connector

pytestmark = pytest.mark.skipif(
    os.environ.get("TI_LIVE_NVD_TESTS") != "1",
    reason="live NVD tests are opt-in: set TI_LIVE_NVD_TESTS=1",
)


def test_recent_window_is_fetched_and_normalized() -> None:
    settings = make_settings(
        nvd_api_key=os.environ.get("TI_NVD_API_KEY") or None, nvd_results_per_page=50
    )
    connector = create_nvd_connector(settings)
    end = datetime.now(UTC)
    try:
        page = connector.fetch_page(SyncWindow(end - timedelta(days=2), end), 0)
    finally:
        connector.close()

    # NVD modifies records every day; an empty two-day window would be unusual.
    assert page.total_results > 0
    assert page.records, "no record in the page could be normalized"
    assert len(page.failures) <= len(page.records)
    for record in page.records:
        assert record.cve_id is not None
        assert record.source_url is not None
        assert record.last_modified_at is not None
        assert (
            end - timedelta(days=2, hours=1) <= record.last_modified_at <= end + timedelta(hours=1)
        )
