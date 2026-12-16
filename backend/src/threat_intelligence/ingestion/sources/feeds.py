"""Vetted RSS/Atom feeds for the intelligence feed.

Feeds are defined here, in code, with a fixed URL and host allowlist: no URL is ever taken
from configuration or data (no SSRF surface). The operator chooses which of them to enable
with ``TI_FEEDS``. Each feed declares what may be stored, according to its terms:

* ``metadata``: title, link and publication time only (content under copyright with no
  reuse grant). The original is always one click away.
* ``excerpt``: additionally a short plain-text excerpt, for content whose terms permit
  reuse (for example works of the US federal government, which are public domain).

Feeds whose URL or terms could not be verified from the implementation environment are
marked ``verified=False``: they are available but must be checked by the operator before
being enabled (see docs/INGESTION.md).
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from urllib.parse import urlsplit

import httpx2

from threat_intelligence.ingestion.connector import (
    MalformedResponseError,
    RecordFailure,
    SourcePage,
    SyncWindow,
)
from threat_intelligence.ingestion.feed_parser import FeedFormatError, excerpt, parse_feed
from threat_intelligence.ingestion.http import JsonSourceClient, MinIntervalRateLimiter, RetryPolicy
from threat_intelligence.intelligence.domain import Category, FeedItemRecord, cve_mentions

ContentPolicy = Literal["metadata", "excerpt"]

MAX_WINDOW = timedelta(days=36_500)
WINDOW_OVERLAP = timedelta(0)
INITIAL_WINDOW = timedelta(days=1)
REQUEST_INTERVAL_SECONDS = 1.0
REQUEST_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
EXCERPT_LENGTH = 320
FEED_ACCEPT = "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8"


@dataclass(frozen=True, slots=True)
class FeedDefinition:
    key: str
    display_name: str
    url: str
    category: Category
    content_policy: ContentPolicy
    publisher: str
    terms_url: str
    attribution: str
    # Whether URL, format and terms were checked when the feed was added.
    verified: bool
    verification_note: str

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""


FEEDS: dict[str, FeedDefinition] = {
    feed.key: feed
    for feed in (
        FeedDefinition(
            key="nodejs_security",
            display_name="Node.js vulnerability reports",
            url="https://nodejs.org/en/feed/vulnerability.xml",
            category=Category.VENDOR,
            content_policy="metadata",
            publisher="OpenJS Foundation and Node.js contributors",
            terms_url="https://nodejs.org/en/about",
            attribution="Node.js security release announcements from nodejs.org. "
            "Copyright OpenJS Foundation and Node.js contributors.",
            verified=True,
            verification_note="URL and RSS 2.0 format verified 2026-12-15. The site states "
            "'All rights reserved', so only titles, links and dates are stored.",
        ),
        FeedDefinition(
            key="cisa_advisories",
            display_name="CISA cybersecurity advisories",
            url="https://www.cisa.gov/cybersecurity-advisories/all.xml",
            category=Category.ADVISORY,
            content_policy="excerpt",
            publisher="Cybersecurity and Infrastructure Security Agency (CISA)",
            terms_url="https://www.cisa.gov/privacy-policy",
            attribution="Advisories from CISA (cisa.gov), a US federal government work. "
            "Use does not imply endorsement by CISA or DHS.",
            verified=False,
            verification_note="US federal government works are public domain (17 U.S.C. 105). "
            "The feed URL could not be reached from the implementation environment.",
        ),
        FeedDefinition(
            key="cisa_ics_advisories",
            display_name="CISA ICS advisories",
            url="https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
            category=Category.ADVISORY,
            content_policy="excerpt",
            publisher="Cybersecurity and Infrastructure Security Agency (CISA)",
            terms_url="https://www.cisa.gov/privacy-policy",
            attribution="Industrial control system advisories from CISA (cisa.gov), a US "
            "federal government work. Use does not imply endorsement by CISA or DHS.",
            verified=False,
            verification_note="US federal government works are public domain (17 U.S.C. 105). "
            "The feed URL could not be reached from the implementation environment.",
        ),
        FeedDefinition(
            key="cisa_news",
            display_name="CISA news",
            url="https://www.cisa.gov/news.xml",
            category=Category.NEWS,
            content_policy="excerpt",
            publisher="Cybersecurity and Infrastructure Security Agency (CISA)",
            terms_url="https://www.cisa.gov/privacy-policy",
            attribution="News from CISA (cisa.gov), a US federal government work. "
            "Use does not imply endorsement by CISA or DHS.",
            verified=False,
            verification_note="US federal government works are public domain (17 U.S.C. 105). "
            "The feed URL could not be reached from the implementation environment.",
        ),
        FeedDefinition(
            key="ncsc_uk_reports",
            display_name="UK NCSC threat reports",
            url="https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml",
            category=Category.THREAT,
            content_policy="metadata",
            publisher="UK National Cyber Security Centre (NCSC)",
            terms_url="https://www.ncsc.gov.uk/section/about-this-website/copyright",
            attribution="Threat reports from the UK National Cyber Security Centre "
            "(ncsc.gov.uk). Crown copyright.",
            verified=False,
            verification_note="The feed URL and licence (expected: Open Government Licence) "
            "could not be verified; only titles, links and dates are stored.",
        ),
    )
}


def feed_source_name(key: str) -> str:
    return key


class FeedConnector:
    """Reads one feed. A snapshot source: every run reads the current document whole."""

    max_window = MAX_WINDOW
    window_overlap = WINDOW_OVERLAP

    def __init__(
        self,
        feed: FeedDefinition,
        client: JsonSourceClient,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.feed = feed
        self.name = feed_source_name(feed.key)
        self.display_name = feed.display_name
        self.attribution = feed.attribution
        self.terms_url = feed.terms_url
        self._client = client
        self._clock = clock

    def close(self) -> None:
        self._client.close()

    def fetch_page(self, window: SyncWindow, start_index: int) -> SourcePage[FeedItemRecord]:
        document = self._client.get_bytes({})
        try:
            parsed = parse_feed(document, self.feed.url, self._clock())
        except FeedFormatError as error:
            raise MalformedResponseError(str(error)) from None
        records = tuple(
            FeedItemRecord(
                source=self.name,
                item_key=item.key,
                url=item.url,
                title=item.title,
                # Only what the feed's terms permit is stored.
                summary=excerpt(item.text, EXCERPT_LENGTH)
                if self.feed.content_policy == "excerpt"
                else None,
                category=self.feed.category,
                published_at=item.published_at,
                source_updated_at=item.updated_at,
                cve_ids=cve_mentions(item.title, item.text),
            )
            for item in parsed.items
        )
        return SourcePage(
            records=records,
            failures=tuple(RecordFailure(None, reason) for reason in parsed.rejected),
            next_start_index=None,
            total_results=parsed.total,
            item_count=parsed.total,
        )


def create_feed_connector(
    feed: FeedDefinition,
    *,
    transport: httpx2.BaseTransport | None = None,
    retry: RetryPolicy | None = None,
    rate_limiter: MinIntervalRateLimiter | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], datetime] | None = None,
) -> FeedConnector:
    client = JsonSourceClient(
        endpoint=feed.url,
        allowed_hosts=frozenset({feed.host}),
        timeout_seconds=REQUEST_TIMEOUT_SECONDS,
        max_response_bytes=MAX_RESPONSE_BYTES,
        rate_limiter=rate_limiter or MinIntervalRateLimiter(REQUEST_INTERVAL_SECONDS),
        retry=retry or RetryPolicy(max_attempts=3, backoff_base=10.0),
        accept=FEED_ACCEPT,
        transport=transport,
        sleep=sleep,
    )
    return FeedConnector(feed, client, clock or (lambda: datetime.now(UTC)))
