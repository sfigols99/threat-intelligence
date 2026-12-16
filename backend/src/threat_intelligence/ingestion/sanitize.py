"""Sanitization shared by all connectors. Source content is untrusted data.

Text is stored as plain text without control characters; URLs are kept only when they
are absolute http(s) URLs of bounded length without whitespace or control characters.
Nothing here fetches or interprets a URL.
"""

import re
from typing import Any

MAX_URL_LENGTH = 2048
_URL_IN_TEXT = re.compile(r"https?://[^\s;<>\"']+", re.IGNORECASE)


def clean_text(value: str | None) -> str | None:
    """Remove NUL and other control characters (except tab/newlines); empty means unknown."""
    if value is None:
        return None
    cleaned = "".join(ch for ch in value if ch in "\t\n\r" or ord(ch) >= 32).strip()
    return cleaned or None


def strip_nul(value: Any) -> Any:
    """PostgreSQL cannot store U+0000 in text or JSONB; drop it from stored payloads."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [strip_nul(item) for item in value]
    if isinstance(value, dict):
        return {strip_nul(key): strip_nul(item) for key, item in value.items()}
    return value


def valid_url(url: str) -> bool:
    lowered = url.lower()
    return (
        len(url) <= MAX_URL_LENGTH
        and lowered.startswith(("https://", "http://"))
        and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)
    )


def urls_in_text(text: str | None, limit: int = 50) -> tuple[str, ...]:
    """Distinct http(s) URLs mentioned in free text, in order, without trailing punctuation."""
    if not text:
        return ()
    found: list[str] = []
    for match in _URL_IN_TEXT.finditer(text):
        url = match.group(0).rstrip(".,)]")
        if valid_url(url) and url not in found:
            found.append(url)
            if len(found) == limit:
                break
    return tuple(found)
