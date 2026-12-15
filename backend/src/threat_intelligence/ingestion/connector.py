"""The contract between the synchronization engine and source connectors.

A connector fetches one page of records modified within a time window and returns them
normalized to domain types. The engine owns everything else: locking, run tracking,
checkpoints, persistence (through the source's page store) and scheduling.

Two kinds of source fit this contract:

* Incremental sources (NVD) return the records modified inside the window.
* Snapshot sources (CISA KEV, FIRST EPSS) ignore the window and return pages of their
  complete current dataset. The engine's window bookkeeping still provides checkpoints
  (the position inside the snapshot) and the cursor (when the last complete snapshot
  was read), which drive freshness and scheduling exactly as for incremental sources.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol


@dataclass(frozen=True, slots=True)
class SyncWindow:
    """Half-open range of source modification times, ``[start, end)``."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("window bounds must be timezone-aware")
        if self.start >= self.end:
            raise ValueError("window start must precede its end")


@dataclass(frozen=True, slots=True)
class RecordFailure:
    """A source record that could not be normalized. Contains no source content."""

    record_id: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class SourcePage[R]:
    records: tuple[R, ...]
    failures: tuple[RecordFailure, ...] = ()
    # Index of the next page within the window, or None when the window is exhausted.
    next_start_index: int | None = None
    total_results: int = 0
    # How many raw items the page contained (records + failures).
    item_count: int = 0
    # The page holds a snapshot source's complete current dataset in one page, so records
    # missing from it are no longer listed by the source.
    complete_snapshot: bool = False


class SourceConnector[R](Protocol):
    name: str
    display_name: str
    attribution: str
    terms_url: str
    # Longest window the source accepts in one query.
    max_window: timedelta
    # How far before the previous cursor an incremental synchronization starts again,
    # to absorb clock skew and records the source indexes late. Overlap is harmless:
    # unchanged records are detected by content hash.
    window_overlap: timedelta

    def fetch_page(self, window: SyncWindow, start_index: int) -> SourcePage[R]:
        """Fetch one page. Raises :class:`SourceError` subclasses on failure."""
        ...

    def close(self) -> None: ...


class SourceError(Exception):
    """A source could not be read. Messages are application-generated and safe to store."""

    code = "source_error"
    retryable = False


class SourceUnavailableError(SourceError):
    """Transient: timeouts, connection errors, rate limiting or 5xx after all retries."""

    code = "source_unavailable"
    retryable = True


class SourceRequestRejectedError(SourceError):
    """The source rejected the request (4xx other than rate limiting, unexpected redirect)."""

    code = "request_rejected"


class MalformedResponseError(SourceError):
    """The response is not the documented format (invalid JSON, missing envelope fields)."""

    code = "malformed_response"


class ResponseTooLargeError(SourceError):
    """The response exceeded the configured size limit."""

    code = "response_too_large"


class IncompleteResponseError(SourceError):
    """The source returned no records before the end of the result set it reported.

    Transient: the position is retried, and the window is never closed on such a page.
    """

    code = "incomplete_response"
    retryable = True
