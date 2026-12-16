"""Normalized feed items, deduplication keys and CVE extraction."""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

CVE_MENTION = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)
MAX_CVE_MENTIONS = 50
_TRACKING_PARAMS = re.compile(r"^(utm_[a-z]+|fbclid|gclid|mc_cid|mc_eid)$", re.IGNORECASE)


class Category(StrEnum):
    # Security advisories from governments and coordinators (e.g. CISA, NCSC).
    ADVISORY = "advisory"
    # Vendor security announcements and releases.
    VENDOR = "vendor"
    # Threat reports and emerging threats.
    THREAT = "threat"
    # Incident reports.
    INCIDENT = "incident"
    # Cybersecurity news.
    NEWS = "news"


def normalize_url(url: str) -> str:
    """A URL form for deduplication: lowercase scheme and host, no default port, fragment,
    tracking parameters or trailing slash."""
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    port = parts.port
    netloc = host if port in {None, 80, 443} else f"{host}:{port}"
    query = urlencode(
        [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if not _TRACKING_PARAMS.match(k)
        ]
    )
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, query, ""))


def dedup_key(url: str) -> str:
    return hashlib.sha256(normalize_url(url).encode("utf-8")).hexdigest()


def cve_mentions(*texts: str | None) -> tuple[str, ...]:
    """Distinct CVE identifiers mentioned in the texts, uppercase, in order of appearance."""
    found: dict[str, None] = {}
    for text in texts:
        for match in CVE_MENTION.finditer(text or ""):
            found.setdefault(match.group(0).upper(), None)
            if len(found) >= MAX_CVE_MENTIONS:
                return tuple(found)
    return tuple(found)


@dataclass(frozen=True, slots=True)
class FeedItemRecord:
    source: str
    item_key: str
    url: str
    title: str
    summary: str | None
    category: Category
    published_at: datetime | None
    source_updated_at: datetime | None
    cve_ids: tuple[str, ...]
    content_hash: str = field(init=False)

    def __post_init__(self) -> None:
        digest = hashlib.sha256()
        for part in (
            self.url,
            self.title,
            self.summary or "",
            self.category.value,
            self.published_at.isoformat() if self.published_at else "",
            self.source_updated_at.isoformat() if self.source_updated_at else "",
            ",".join(self.cve_ids),
        ):
            digest.update(part.encode("utf-8"))
            digest.update(b"\x1f")
        object.__setattr__(self, "content_hash", digest.hexdigest())
