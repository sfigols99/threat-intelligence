"""Intelligence feed: connector content policy, storage, deduplication, API and relevance."""

import dataclasses
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from tests.helpers import ClientFactory, make_settings, register_and_login
from tests.ingestion_helpers import FakeClock, FakeMonotonic, RecordingHandler, make_item
from tests.watchlist_helpers import cpe_match, item_with_products
from threat_intelligence.ingestion.connector import MalformedResponseError, SyncWindow
from threat_intelligence.ingestion.engine import SyncOptions, synchronize_source
from threat_intelligence.ingestion.http import MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.ingestion.models import IngestionSourceState, RunTrigger
from threat_intelligence.ingestion.registry import SOURCES, SourceKind
from threat_intelligence.ingestion.sources import feeds
from threat_intelligence.ingestion.sources.nvd import normalize_item
from threat_intelligence.ingestion.storage import store_feed_page
from threat_intelligence.intelligence.domain import Category
from threat_intelligence.intelligence.models import IntelligenceItem
from threat_intelligence.vulnerabilities.store import upsert_source_vulnerability

FIXTURES = Path(__file__).parent / "fixtures" / "feeds"
NOW = datetime(2099, 3, 1, 12, tzinfo=UTC)
WINDOW = SyncWindow(NOW - timedelta(days=1), NOW)
FEED = "/api/v1/feed"

VENDOR_FEED = dataclasses.replace(
    feeds.FEEDS["nodejs_security"], key="test_vendor", url="https://vendor.example/feed.xml"
)
GOV_FEED = dataclasses.replace(
    feeds.FEEDS["cisa_advisories"],
    key="test_gov",
    url="https://advisories.example.gov/all.xml",
    category=Category.ADVISORY,
)


def _connector(feed: feeds.FeedDefinition, document: bytes | int) -> feeds.FeedConnector:
    response = (
        httpx2.Response(document)
        if isinstance(document, int)
        else httpx2.Response(200, content=document)
    )
    clock = FakeMonotonic()
    return feeds.create_feed_connector(
        feed,
        transport=httpx2.MockTransport(RecordingHandler([response, response])),
        retry=RetryPolicy(max_attempts=2, backoff_base=1.0),
        rate_limiter=MinIntervalRateLimiter(0, clock=clock, sleep=clock.sleep),
        sleep=clock.sleep,
        clock=lambda: NOW,
    )


def _store(db: Session, feed: feeds.FeedDefinition, name: str, at: datetime = NOW) -> Any:
    page = _connector(feed, (FIXTURES / name).read_bytes()).fetch_page(WINDOW, 0)
    result = store_feed_page(db, page, at)
    db.commit()
    return result


# --- Catalog and configuration -----------------------------------------------------------


def test_every_catalog_feed_is_a_disabled_feed_source_by_default() -> None:
    settings = make_settings()
    for key, feed in feeds.FEEDS.items():
        definition = SOURCES[key]
        assert definition.kind == SourceKind.FEED
        assert not definition.is_enabled(settings)
        assert feed.url.startswith("https://")
        assert feed.host
    assert SOURCES["nodejs_security"].is_enabled(make_settings(feeds="nodejs_security"))


def test_unknown_feeds_are_rejected_in_configuration() -> None:
    assert make_settings(feeds=" NodeJS_Security , nodejs_security").feeds == ("nodejs_security",)
    with pytest.raises(ValidationError, match="Unknown feeds"):
        make_settings(feeds="nodejs_security,https://evil.example/feed")


def test_the_feed_url_is_fixed_and_redirects_are_refused() -> None:
    handler = RecordingHandler(
        [httpx2.Response(302, headers={"location": "http://169.254.169.254/"})]
    )
    connector = feeds.create_feed_connector(
        VENDOR_FEED,
        transport=httpx2.MockTransport(handler),
        rate_limiter=MinIntervalRateLimiter(0, clock=FakeMonotonic(), sleep=lambda _: None),
    )
    with pytest.raises(Exception, match="redirect"):
        connector.fetch_page(WINDOW, 0)
    assert str(handler.requests[0].url) == "https://vendor.example/feed.xml"
    assert "application/rss+xml" in handler.requests[0].headers["accept"]


# --- Connector ---------------------------------------------------------------------------


def test_metadata_feeds_store_no_text() -> None:
    page = _connector(VENDOR_FEED, (FIXTURES / "rss2.xml").read_bytes()).fetch_page(WINDOW, 0)

    first = page.records[0]
    assert first.summary is None
    assert first.category == Category.VENDOR
    # CVE mentions are extracted from the text even when the text is not stored.
    assert first.cve_ids == ("CVE-2099-0001", "CVE-2099-1000")
    assert len(page.failures) == 2


def test_excerpt_feeds_store_a_short_plain_text_excerpt() -> None:
    page = _connector(GOV_FEED, (FIXTURES / "atom.xml").read_bytes()).fetch_page(WINDOW, 0)

    summary = page.records[0].summary
    assert summary is not None
    assert len(summary) <= feeds.EXCERPT_LENGTH
    assert summary.endswith("…")
    assert "<" not in summary


def test_malformed_feeds_fail_the_run() -> None:
    with pytest.raises(MalformedResponseError):
        _connector(VENDOR_FEED, b"<!DOCTYPE x [<!ENTITY a 'b'>]><rss/>").fetch_page(WINDOW, 0)


# --- Storage -----------------------------------------------------------------------------


def test_items_are_stored_idempotently(db: Session) -> None:
    first = _store(db, VENDOR_FEED, "rss2.xml")
    second = _store(db, VENDOR_FEED, "rss2.xml", NOW + timedelta(hours=1))

    assert (first.created, second.unchanged) == (2, 2)
    item = db.scalars(select(IntelligenceItem).order_by(IntelligenceItem.sort_at.desc())).first()
    assert item is not None
    assert item.last_fetched_at == NOW + timedelta(hours=1)
    assert item.first_seen_at == NOW


def test_full_run_reports_rejected_items_and_freshness(
    engine: Engine, session_factory: sessionmaker[Session], db: Session
) -> None:
    result = synchronize_source(
        engine=engine,
        session_factory=session_factory,
        connector=_connector(VENDOR_FEED, (FIXTURES / "rss2.xml").read_bytes()),
        options=SyncOptions(
            trigger=RunTrigger.MANUAL, initial_window=feeds.INITIAL_WINDOW, budget_seconds=60
        ),
        store=store_feed_page,
        clock=FakeClock(NOW),
    )

    assert (result.status, result.counters.created, result.counters.failed) == (
        "partially_succeeded",
        2,
        2,
    )
    assert db.get_one(IngestionSourceState, "test_vendor").synced_through == NOW


# --- API ---------------------------------------------------------------------------------


@pytest.fixture
def stored(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    for feed in (VENDOR_FEED, GOV_FEED):
        monkeypatch.setitem(SOURCES, feed.key, feeds_definition(feed))
    _store(db, VENDOR_FEED, "rss2.xml")
    _store(db, GOV_FEED, "atom.xml")


def feeds_definition(feed: feeds.FeedDefinition) -> Any:
    from threat_intelligence.ingestion.registry import _feed_definition

    return _feed_definition(feed)


@pytest.fixture
def user(client: TestClient) -> TestClient:
    register_and_login(client, "analyst@example.com")
    return client


def _titles(response: Any) -> list[str]:
    assert response.status_code == 200, response.text
    return [item["title"] for item in response.json()["items"]]


def test_feed_is_deduplicated_newest_first_with_provenance(user: TestClient, stored: None) -> None:
    body = user.get(FEED).json()

    # The repost of the vendor release is the same story: shown once, with both sources.
    assert body["total"] == 3
    titles = [item["title"] for item in body["items"]]
    assert titles == [
        "AA99-060A: Exploitation of Widget Server CVE-2099-0001",
        "Wednesday, March 1, 2099 Security Releases",
        "Widget Server 2.4.7 released",
    ]
    release = body["items"][1]
    assert release["source"] == "test_vendor"
    assert release["summary"] is None
    assert [report["source"] for report in release["also_reported_by"]] == ["test_gov"]
    assert release["also_reported_by"][0]["url"] == (
        "https://vendor.example/blog/march-2099-security-releases"
    )
    advisory = body["items"][0]
    assert advisory["category"] == "advisory"
    assert "Use does not imply endorsement" in advisory["attribution"]


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        (
            {"q": "widget"},
            [
                "AA99-060A: Exploitation of Widget Server CVE-2099-0001",
                "Widget Server 2.4.7 released",
            ],
        ),
        # Within the filter, the government repost represents the vendor's story.
        (
            {"category": "advisory"},
            ["Same story reported again", "AA99-060A: Exploitation of Widget Server CVE-2099-0001"],
        ),
        (
            {"source": "test_vendor"},
            ["Wednesday, March 1, 2099 Security Releases", "Widget Server 2.4.7 released"],
        ),
        ({"cve": "cve-2099-1000"}, ["Wednesday, March 1, 2099 Security Releases"]),
        ({"published_to": "2099-02-28T23:59:59Z"}, ["Widget Server 2.4.7 released"]),
        ({"q": "'); DROP TABLE intelligence_items; --"}, []),
    ],
)
def test_feed_filters(
    user: TestClient, stored: None, params: dict[str, str], expected: list[str]
) -> None:
    assert _titles(user.get(FEED, params=params)) == expected
    assert user.get(FEED).json()["total"] == 3


@pytest.mark.parametrize(
    "params",
    [
        {"category": "rumor"},
        {"cve": "CVE-99"},
        {"source": "../../etc"},
        {"published_from": "2099-03-02T00:00:00Z", "published_to": "2099-03-01T00:00:00Z"},
        {"page_size": "101"},
        {"unexpected": "1"},
    ],
)
def test_invalid_feed_queries(user: TestClient, params: dict[str, str]) -> None:
    assert user.get(FEED, params=params).status_code == 422


def test_feed_requires_authentication(client: TestClient) -> None:
    assert client.get(FEED).status_code == 401


def test_watchlist_relevance_is_per_user(
    client_factory: ClientFactory, stored: None, db: Session
) -> None:
    upsert_source_vulnerability(
        db,
        normalize_item(
            item_with_products(
                "CVE-2099-0001",
                [cpe_match("cpe:2.3:a:example_vendor:widget_server:*:*:*:*:*:*:*:*")],
            )
        ),
        NOW,
    )
    db.commit()
    alice, bob = client_factory(), client_factory()
    register_and_login(alice, "alice@example.com")
    register_and_login(bob, "bob@example.com")
    alice.post(
        "/api/v1/watchlist",
        json={"kind": "product", "vendor": "example_vendor", "product": "widget_server"},
    )
    bob.post("/api/v1/watchlist", json={"kind": "keyword", "keyword": "Widget Server 2.4.7"})

    alice_items = {
        item["title"]: item["watchlist_relevance"] for item in alice.get(FEED).json()["items"]
    }
    # Mentions CVE-2099-0001, whose applicability lists the followed product: identifier.
    assert alice_items["Wednesday, March 1, 2099 Security Releases"] == "identifier"
    # Mentions the product name only: potential text match.
    assert alice_items["Widget Server 2.4.7 released"] == "text"
    assert _titles(bob.get(FEED, params={"watchlist": "true"})) == ["Widget Server 2.4.7 released"]
    assert len(_titles(alice.get(FEED, params={"watchlist": "true"}))) == 3


def test_related_intelligence_on_vulnerability_detail(
    user: TestClient, stored: None, db: Session
) -> None:
    upsert_source_vulnerability(db, normalize_item(make_item("CVE-2099-0001")), NOW)
    db.commit()

    related = user.get("/api/v1/vulnerabilities/CVE-2099-0001").json()["related_intelligence"]

    assert [item["title"] for item in related] == [
        "AA99-060A: Exploitation of Widget Server CVE-2099-0001",
        "Wednesday, March 1, 2099 Security Releases",
    ]
