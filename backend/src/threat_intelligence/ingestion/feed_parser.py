"""Safe parsing of RSS 2.0, RSS 1.0 (RDF) and Atom feeds into plain-text items.

Feed documents are untrusted:

* XML is parsed with expat and any document type declaration is rejected, so entity
  expansion ("billion laughs") and external entities cannot occur. Undefined entities
  make the document malformed.
* Titles and summaries are reduced to plain text: markup is dropped (script and style
  content included), character references are decoded and control characters removed.
  Nothing is ever rendered as HTML.
* Links are kept only when they resolve to absolute http(s) URLs of bounded length.
* The number of items and the length of every field are bounded.
"""

import re
import xml.parsers.expat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import ClassVar
from urllib.parse import urljoin
from xml.etree.ElementTree import Element, TreeBuilder

from threat_intelligence.ingestion.sanitize import clean_text, valid_url

MAX_ITEMS = 500
MAX_TITLE_LENGTH = 1000
MAX_TEXT_LENGTH = 50_000
MAX_KEY_LENGTH = 512
# A publication time this far in the future is not plausible: it stays unknown.
MAX_CLOCK_SKEW = timedelta(days=2)

ATOM = "http://www.w3.org/2005/Atom"
RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
RSS1 = "http://purl.org/rss/1.0/"
DC = "http://purl.org/dc/elements/1.1/"
CONTENT = "http://purl.org/rss/1.0/modules/content/"

_WHITESPACE = re.compile(r"\s+")


class FeedFormatError(ValueError):
    """The document is not a well-formed, supported feed. The message is safe to store."""


@dataclass(frozen=True, slots=True)
class ParsedItem:
    key: str
    url: str
    title: str
    # Full plain text of the summary/content, before any excerpt policy is applied.
    text: str | None
    published_at: datetime | None
    updated_at: datetime | None


@dataclass(frozen=True, slots=True)
class ParsedFeed:
    items: list[ParsedItem]
    # Items skipped because they lacked a title or a usable link, with a safe reason.
    rejected: list[str]
    total: int


# --- XML ---------------------------------------------------------------------------------


def parse_xml(document: bytes) -> Element:
    """Parse XML without DTD processing. Raises FeedFormatError."""
    builder = TreeBuilder()
    parser = xml.parsers.expat.ParserCreate(namespace_separator=" ")

    def forbid_doctype(*_args: object) -> None:
        raise FeedFormatError("document type declarations are not allowed")

    def name(raw: str) -> str:
        uri, _, local = raw.rpartition(" ")
        return f"{{{uri}}}{local}" if uri else local

    parser.StartDoctypeDeclHandler = forbid_doctype
    parser.EntityDeclHandler = forbid_doctype
    parser.StartElementHandler = lambda tag, attrs: builder.start(
        name(tag), {name(key): value for key, value in attrs.items()}
    )
    parser.EndElementHandler = lambda tag: builder.end(name(tag))
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(document, True)
    except xml.parsers.expat.ExpatError:
        raise FeedFormatError("the feed is not well-formed XML") from None
    try:
        return builder.close()
    except Exception:
        raise FeedFormatError("the feed is not well-formed XML") from None


# --- Text --------------------------------------------------------------------------------


class _TextExtractor(HTMLParser):
    _SKIP: ClassVar[frozenset[str]] = frozenset({"script", "style", "template", "noscript"})
    _BREAK: ClassVar[frozenset[str]] = frozenset(
        {"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "td"}
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skipping = 0

    def handle_starttag(self, tag: str, attrs: object) -> None:
        if tag in self._SKIP:
            self.skipping += 1
        elif tag in self._BREAK:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP and self.skipping:
            self.skipping -= 1
        elif tag in self._BREAK:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self.skipping:
            self.parts.append(data)


def html_to_text(value: str | None, limit: int = MAX_TEXT_LENGTH) -> str | None:
    """Plain text of an HTML fragment (or plain text): no markup, single spaces."""
    if not value:
        return None
    extractor = _TextExtractor()
    extractor.feed(value[: limit * 4])
    extractor.close()
    text = clean_text(_WHITESPACE.sub(" ", "".join(extractor.parts)))
    return text[:limit].rstrip() if text else None


def excerpt(text: str | None, limit: int) -> str | None:
    """A short excerpt, cut at a word boundary and marked with an ellipsis when shortened."""
    if not text or limit <= 0:
        return None
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    space = cut.rfind(" ")
    if space > limit // 2:
        cut = cut[:space]
    return cut.rstrip(" ,.;:") + "…"


# --- Dates -------------------------------------------------------------------------------


def parse_date(value: str | None, now: datetime) -> datetime | None:
    """RFC 822 (RSS) or ISO 8601 (Atom, Dublin Core) dates; naive times are read as UTC."""
    if not value:
        return None
    text = value.strip()
    parsed: datetime | None = None
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed is None:
        return None
    parsed = parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    return None if parsed > now + MAX_CLOCK_SKEW else parsed


# --- Feed formats ------------------------------------------------------------------------


def _text(element: Element | None) -> str | None:
    if element is None:
        return None
    return "".join(element.itertext())


def _child(element: Element, *names: str) -> Element | None:
    for name in names:
        found = element.find(name)
        if found is not None:
            return found
    return None


def _atom_link(entry: Element) -> str | None:
    links = entry.findall(f"{{{ATOM}}}link")
    for link in links:
        if link.get("rel", "alternate") == "alternate" and link.get("href"):
            return link.get("href")
    return links[0].get("href") if links else None


def _resolve(url: str | None, base: str) -> str | None:
    if not url:
        return None
    resolved = urljoin(base, url.strip())
    return resolved if valid_url(resolved) else None


_Fields = tuple[str | None, str | None, str | None, str | None, str | None, str | None]


def parse_feed(document: bytes, base_url: str, now: datetime) -> ParsedFeed:
    root = parse_xml(document)
    fields: Callable[[Element], _Fields]
    if root.tag == "rss":
        channel = root.find("channel")
        entries = channel.findall("item") if channel is not None else []
        fields = _rss2_fields
    elif root.tag == f"{{{ATOM}}}feed":
        entries = root.findall(f"{{{ATOM}}}entry")
        fields = _atom_fields
    elif root.tag == f"{{{RDF}}}RDF":
        entries = root.findall(f"{{{RSS1}}}item")
        fields = _rss1_fields
    else:
        raise FeedFormatError("the document is not an RSS or Atom feed")

    items: list[ParsedItem] = []
    rejected: list[str] = []
    seen: set[str] = set()
    for entry in entries[:MAX_ITEMS]:
        raw_title, raw_link, raw_key, raw_text, published, updated = fields(entry)
        title = html_to_text(raw_title, MAX_TITLE_LENGTH)
        url = _resolve(raw_link, base_url)
        if not title:
            rejected.append("item without a title")
            continue
        if not url:
            rejected.append("item without an http(s) link")
            continue
        key = clean_text(raw_key) or url
        if len(key) > MAX_KEY_LENGTH:
            key = url[:MAX_KEY_LENGTH]
        if key in seen:
            rejected.append("duplicate item in feed")
            continue
        seen.add(key)
        items.append(
            ParsedItem(
                key=key,
                url=url,
                title=title,
                text=html_to_text(raw_text),
                published_at=parse_date(published, now),
                updated_at=parse_date(updated, now),
            )
        )
    return ParsedFeed(items=items, rejected=rejected, total=len(entries))


def _rss2_fields(item: Element) -> _Fields:
    return (
        _text(item.find("title")),
        _text(item.find("link")),
        _text(item.find("guid")),
        _text(_child(item, "description", f"{{{CONTENT}}}encoded")),
        _text(_child(item, "pubDate", f"{{{DC}}}date")),
        None,
    )


def _rss1_fields(item: Element) -> _Fields:
    return (
        _text(item.find(f"{{{RSS1}}}title")),
        _text(item.find(f"{{{RSS1}}}link")),
        item.get(f"{{{RDF}}}about"),
        _text(item.find(f"{{{RSS1}}}description")),
        _text(item.find(f"{{{DC}}}date")),
        None,
    )


def _atom_fields(entry: Element) -> _Fields:
    published = _text(entry.find(f"{{{ATOM}}}published"))
    updated = _text(entry.find(f"{{{ATOM}}}updated"))
    return (
        _text(entry.find(f"{{{ATOM}}}title")),
        _atom_link(entry),
        _text(entry.find(f"{{{ATOM}}}id")),
        _text(_child(entry, f"{{{ATOM}}}summary", f"{{{ATOM}}}content")),
        published or updated,
        updated,
    )
