"""Response contract of the overview dashboard."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from threat_intelligence.api.feed_schemas import FeedItemRead
from threat_intelligence.api.intelligence_schemas import SourceStatusRead, VulnerabilitySummary
from threat_intelligence.dashboard.metrics import MetricStatus, TimeRange


class DashboardQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    range: TimeRange = TimeRange.WEEK


class MetricRead(BaseModel):
    key: str
    label: str
    definition: str = Field(description="How the value is computed.")
    value: int | None = Field(description="null when the metric cannot be computed; never 0 then.")
    status: MetricStatus
    reason: str | None


class CoverageRead(BaseModel):
    catalog_since: datetime | None = Field(
        description="Publications are complete from here on (start of the collected NVD history)."
    )
    nvd_synced_through: datetime | None
    kev_synced_through: datetime | None
    epss_synced_through: datetime | None


class TrendBucketRead(BaseModel):
    start: datetime
    total: int | None = Field(description="null for buckets before the collected history.")
    by_severity: dict[str, int]


class TrendRead(BaseModel):
    bucket: Literal["hour", "day"]
    buckets: list[TrendBucketRead]


class DashboardRead(BaseModel):
    generated_at: datetime
    range: TimeRange
    start: datetime
    coverage: CoverageRead
    metrics: list[MetricRead]
    trend: TrendRead
    severity_distribution: dict[str, int] | None = Field(
        description="Publications in the range by representative severity; 'unknown' has no CVSS."
    )
    recent_published: list[VulnerabilitySummary]
    recent_updated: list[VulnerabilitySummary] = Field(
        description="Older records modified in the range (new publications excluded)."
    )
    recently_exploited: list[VulnerabilitySummary] = Field(
        description="Most recent additions to the CISA KEV catalog."
    )
    watchlist_matches: list[VulnerabilitySummary] | None = Field(
        description="Publications in the range matching your watchlist; null without a watchlist."
    )
    intelligence: list[FeedItemRead]
    sources: list[SourceStatusRead]
