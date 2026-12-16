"""Request and response contracts for technology watchlists."""

import uuid
from datetime import datetime
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from threat_intelligence.api.patterns import CPE_COMPONENT_PATTERN
from threat_intelligence.watchlists.matching import MatchEvidence
from threat_intelligence.watchlists.models import WatchKind, WatchlistEntry
from threat_intelligence.watchlists.service import MAX_ENTRIES_PER_USER, normalize_keyword
from threat_intelligence.watchlists.technologies import EntryStatistics, Technology

MatchType = Literal["identifier", "text"]


def match_type(kind: WatchKind | str) -> MatchType:
    return "text" if WatchKind(kind) == WatchKind.KEYWORD else "identifier"


class WatchlistEntryCreate(BaseModel):
    """A technology to follow. CPE names are matched exactly (lowercase); keywords as text."""

    model_config = ConfigDict(extra="forbid")

    kind: WatchKind
    vendor: str | None = Field(default=None, pattern=CPE_COMPONENT_PATTERN)
    product: str | None = Field(default=None, pattern=CPE_COMPONENT_PATTERN)
    ecosystem: str | None = Field(default=None, pattern=CPE_COMPONENT_PATTERN)
    keyword: str | None = Field(default=None, min_length=2, max_length=100)

    @field_validator("vendor", "product", "ecosystem", mode="before")
    @classmethod
    def _normalize_cpe(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("keyword", mode="before")
    @classmethod
    def _normalize_keyword(cls, value: object) -> object:
        if isinstance(value, str):
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
                raise ValueError("keyword must not contain control characters")
            return normalize_keyword(value)
        return value

    @model_validator(mode="after")
    def _fields_match_kind(self) -> Self:
        required = {
            WatchKind.VENDOR: {"vendor"},
            WatchKind.PRODUCT: {"vendor", "product"},
            WatchKind.ECOSYSTEM: {"ecosystem"},
            WatchKind.KEYWORD: {"keyword"},
        }[self.kind]
        present = {
            name
            for name in ("vendor", "product", "ecosystem", "keyword")
            if getattr(self, name) is not None
        }
        if present != required:
            raise ValueError(
                f"a {self.kind.value} entry takes exactly: {', '.join(sorted(required))}"
            )
        return self


class WatchlistEntryRead(BaseModel):
    id: uuid.UUID
    kind: WatchKind
    vendor: str | None
    product: str | None
    ecosystem: str | None
    keyword: str | None
    match_type: MatchType = Field(
        description="identifier: exact CPE name match; text: potential match in descriptions."
    )
    created_at: datetime
    matching_vulnerabilities: int = Field(
        description="Non-rejected catalog vulnerabilities this entry matches."
    )
    new_last_7_days: int = Field(description="Of those, published in the last 7 days.")

    @classmethod
    def build(cls, entry: WatchlistEntry, stats: EntryStatistics | None) -> Self:
        return cls(
            id=entry.id,
            kind=WatchKind(entry.kind),
            vendor=entry.vendor,
            product=entry.product,
            ecosystem=entry.ecosystem,
            keyword=entry.keyword,
            match_type=match_type(entry.kind),
            created_at=entry.created_at,
            matching_vulnerabilities=stats.total if stats else 0,
            new_last_7_days=stats.recent if stats else 0,
        )


class WatchlistRead(BaseModel):
    entries: list[WatchlistEntryRead]
    limit: int = MAX_ENTRIES_PER_USER


class TechnologyQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    q: str = Field(min_length=2, max_length=100)
    kind: Literal["vendor", "product", "ecosystem"] = "product"
    limit: int = Field(default=20, ge=1, le=50)


class TechnologyRead(BaseModel):
    kind: WatchKind
    vendor: str | None
    product: str | None
    ecosystem: str | None
    vulnerability_count: int

    @classmethod
    def build(cls, item: Technology) -> Self:
        return cls(
            kind=item.kind,
            vendor=item.vendor,
            product=item.product,
            ecosystem=item.ecosystem,
            vulnerability_count=item.vulnerability_count,
        )


class WatchlistMatchRead(BaseModel):
    """Why a vulnerability matches one of the user's entries. Never confirmed exposure."""

    entry_id: uuid.UUID
    kind: WatchKind
    vendor: str | None
    product: str | None
    ecosystem: str | None
    keyword: str | None
    match_type: MatchType
    evidence: str = Field(description="The matching CPE string, or the keyword that matched.")

    @classmethod
    def build(cls, match: MatchEvidence, entry: WatchlistEntry) -> Self:
        return cls(
            entry_id=entry.id,
            kind=WatchKind(entry.kind),
            vendor=entry.vendor,
            product=entry.product,
            ecosystem=entry.ecosystem,
            keyword=entry.keyword,
            match_type=match.match_type,
            evidence=match.evidence,
        )
