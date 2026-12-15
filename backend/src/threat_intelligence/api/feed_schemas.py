"""Request and response contracts for the intelligence feed."""

import uuid
from datetime import datetime
from typing import Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from threat_intelligence.intelligence.domain import Category
from threat_intelligence.intelligence.models import IntelligenceItem

MAX_PAGE_SIZE = 100
MAX_RESULT_WINDOW = 10_000
CVE_PATTERN = r"^[Cc][Vv][Ee]-\d{4}-\d{4,19}$"

Relevance = Literal["identifier", "text"]


class FeedQuery(BaseModel):
    """Query parameters of ``GET /api/v1/feed``. Unknown parameters are rejected."""

    model_config = ConfigDict(extra="forbid")

    q: str | None = Field(default=None, min_length=1, max_length=200)
    source: list[str] = Field(default_factory=list, max_length=20)
    category: list[Category] = Field(default_factory=list, max_length=len(Category))
    published_from: AwareDatetime | None = None
    published_to: AwareDatetime | None = None
    cve: str | None = Field(default=None, pattern=CVE_PATTERN, description="Items mentioning it.")
    watchlist: bool = Field(default=False, description="Only items relevant to your watchlist.")
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=25, ge=1, le=MAX_PAGE_SIZE)

    @model_validator(mode="after")
    def _check(self) -> Self:
        for source in self.source:
            if not 1 <= len(source) <= 32 or not source.replace("_", "").replace("-", "").isalnum():
                raise ValueError("invalid source")
        if self.published_from and self.published_to and self.published_from > self.published_to:
            raise ValueError("published_from must not be after published_to")
        if self.page * self.page_size > MAX_RESULT_WINDOW:
            raise ValueError(f"page * page_size must not exceed {MAX_RESULT_WINDOW}")
        return self


class FeedReportRead(BaseModel):
    """Where a story was published: source, link and attribution."""

    source: str
    source_name: str
    url: str = Field(description="Link to the original; never fetched by this application.")
    published_at: datetime | None
    attribution: str | None


class FeedItemRead(BaseModel):
    id: uuid.UUID
    title: str
    url: str
    summary: str | None = Field(
        description="Short plain-text excerpt, only where the feed's terms permit it."
    )
    category: Category
    published_at: datetime | None = Field(description="null when the feed gave no date.")
    first_seen_at: datetime
    source: str
    source_name: str
    attribution: str | None
    cve_ids: list[str] = Field(description="CVE identifiers mentioned in the item.")
    also_reported_by: list[FeedReportRead]
    watchlist_relevance: Relevance | None = Field(
        default=None,
        description="identifier: mentions a CVE affecting a followed technology; "
        "text: mentions a followed name or keyword (potential).",
    )

    @classmethod
    def build(
        cls,
        item: IntelligenceItem,
        names: dict[str, tuple[str, str]],
        others: list[IntelligenceItem] | None = None,
        relevance: Relevance | None = None,
    ) -> Self:
        name, attribution = names.get(item.source, (item.source, ""))
        return cls(
            id=item.id,
            title=item.title,
            url=item.url,
            summary=item.summary,
            category=Category(item.category),
            published_at=item.published_at,
            first_seen_at=item.first_seen_at,
            source=item.source,
            source_name=name,
            attribution=attribution or None,
            cve_ids=list(item.cve_ids),
            also_reported_by=[
                FeedReportRead(
                    source=other.source,
                    source_name=names.get(other.source, (other.source, ""))[0],
                    url=other.url,
                    published_at=other.published_at,
                    attribution=names.get(other.source, (other.source, ""))[1] or None,
                )
                for other in others or []
            ],
            watchlist_relevance=relevance,
        )


class FeedPage(BaseModel):
    items: list[FeedItemRead]
    page: int
    page_size: int
    total: int = Field(description="Distinct stories (duplicates across feeds count once).")
