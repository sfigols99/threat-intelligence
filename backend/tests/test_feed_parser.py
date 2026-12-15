"""Feed parsing: formats, sanitization and resistance to hostile documents."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from threat_intelligence.ingestion.feed_parser import (
    FeedFormatError,
    excerpt,
    html_to_text,
    parse_date,
    parse_feed,
    parse_xml,
)
from threat_intelligence.intelligence.domain import cve_mentions, dedup_key, normalize_url

FIXTURES = Path(__file__).parent / "fixtures" / "feeds"
NOW = datetime(2099, 3, 1, 12, 0, tzinfo=UTC)
BASE = "https://vendor.example/feed.xml"


def _feed(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_rss2_items_are_sanitized_and_resolved() -> None:
    feed = parse_feed(_feed("rss2.xml"), BASE, NOW)

    assert feed.total == 4
    first, second = feed.items
    assert first.title == "Wednesday, March 1, 2099 Security Releases"
    assert first.key == "/blog/march-2099-security-releases?4078000000000"
    assert first.published_at == datetime(2099, 3, 1, tzinfo=UTC)
    # Markup and script content are dropped; entities are decoded.
    assert (
        first.text == "Fixes CVE-2099-0001 and cve-2099-1000 in Widget Server. Upgrade & restart."
    )
    # Relative links resolve against the feed URL; offsets are converted to UTC.
    assert second.url == "https://vendor.example/blog/widget-server-2-4-7"
    assert second.published_at == datetime(2099, 2, 28, 9, 30, tzinfo=UTC)
    assert second.text is None
    assert sorted(feed.rejected) == ["item without a title", "item without an http(s) link"]


def test_atom_and_rss1() -> None:
    atom = parse_feed(_feed("atom.xml"), BASE, NOW)
    advisory, repost = atom.items
    assert advisory.url == "https://advisories.example.gov/aa99-060a"
    assert advisory.published_at == datetime(2099, 3, 1, 9, tzinfo=UTC)
    assert advisory.updated_at == datetime(2099, 3, 1, 11, tzinfo=UTC)
    assert advisory.text is not None
    assert advisory.text.startswith("Threat actors")
    # Without <published>, the update time is the best available date.
    assert repost.published_at == datetime(2099, 3, 1, 13, tzinfo=UTC)

    (item,) = parse_feed(_feed("rss1.xml"), BASE, NOW).items
    assert item.key == "https://news.example/2099/03/01/ransomware"
    assert item.published_at == datetime(2099, 3, 1, 8, tzinfo=UTC)


@pytest.mark.parametrize(
    "document",
    [
        # Entity expansion ("billion laughs").
        b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
        b"<rss><channel><item><title>&lol2;</title></item></channel></rss>",
        # External entity (file disclosure / SSRF).
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        b"<rss><channel><item><title>&x;</title></item></channel></rss>",
        b'<!DOCTYPE rss SYSTEM "http://169.254.169.254/latest/meta-data/"><rss/>',
        b"<rss><channel><item><title>&undefined;</title></item></channel></rss>",
        b"<rss><channel><item>",
        b"not xml at all",
        b"",
    ],
)
def test_hostile_or_malformed_documents_are_rejected(document: bytes) -> None:
    with pytest.raises(FeedFormatError):
        parse_feed(document, BASE, NOW)


def test_unsupported_document_type() -> None:
    with pytest.raises(FeedFormatError, match="not an RSS or Atom feed"):
        parse_feed(b"<html><body>hi</body></html>", BASE, NOW)


def test_namespaces_are_preserved() -> None:
    root = parse_xml(b'<a xmlns="urn:x"><b xmlns:y="urn:y" y:c="1"/></a>')
    assert root.tag == "{urn:x}a"
    child = root.find("{urn:x}b")
    assert child is not None
    assert child.get("{urn:y}c") == "1"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("<p>One</p><p>Two&nbsp;&amp;&#39;three&#39;</p>", "One Two &'three'"),
        ("<style>body{}</style>Visible<script>evil()</script>", "Visible"),
        ("<img src=x onerror=alert(1)>Caption", "Caption"),
        ("plain\x00text\x07", "plaintext"),
        ("   ", None),
        (None, None),
    ],
)
def test_html_to_text(value: str | None, expected: str | None) -> None:
    assert html_to_text(value) == expected


def test_excerpts_are_short_and_marked() -> None:
    text = "word " * 100
    short = excerpt(text.strip(), 40)
    assert short is not None
    assert len(short) <= 40
    assert short.endswith("…")
    assert excerpt("short", 40) == "short"
    assert excerpt("anything", 0) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Wed, 01 Mar 2099 00:00:00 GMT", datetime(2099, 3, 1, tzinfo=UTC)),
        ("2099-03-01T09:00:00Z", datetime(2099, 3, 1, 9, tzinfo=UTC)),
        ("2099-03-01T09:00:00", datetime(2099, 3, 1, 9, tzinfo=UTC)),
        ("2099-03-10T00:00:00Z", None),  # implausibly far in the future
        ("yesterday", None),
        (None, None),
    ],
)
def test_parse_date(value: str | None, expected: datetime | None) -> None:
    assert parse_date(value, NOW) == expected


def test_deduplication_key_ignores_presentation_details() -> None:
    assert normalize_url("HTTPS://Vendor.Example:443/blog/post/?utm_source=rss&id=7#top") == (
        "https://vendor.example/blog/post?id=7"
    )
    assert dedup_key("https://vendor.example/a/") == dedup_key(
        "https://VENDOR.example/a?utm_medium=x"
    )
    assert dedup_key("https://vendor.example/a") != dedup_key("https://vendor.example/b")


def test_cve_mentions_are_normalized_and_bounded() -> None:
    assert cve_mentions("Fixes cve-2099-0001 and CVE-2099-0001", "and CVE-2099-12345") == (
        "CVE-2099-0001",
        "CVE-2099-12345",
    )
    assert cve_mentions("XCVE-2099-0001", None) == ()
    many = " ".join(f"CVE-2099-{n:04d}" for n in range(1000, 1100))
    assert len(cve_mentions(many)) == 50
