"""Overview metrics computed from the catalog, with explicit coverage.

Every metric has a definition and is computed from stored data. A metric whose underlying
source has never been synchronized is unavailable (``None`` with a reason), never zero.
Publication-based metrics are complete only from the start of the collected NVD history
("coverage start"): a range that begins earlier is marked partial, and trend buckets
entirely before it are unknown.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from sqlalchemy import ColumnElement, Select, func, select
from sqlalchemy.orm import Session

from threat_intelligence.exploitation.models import EpssScore, KevEntry
from threat_intelligence.ingestion.models import IngestionRun, IngestionSourceState
from threat_intelligence.vulnerabilities.models import Vulnerability
from threat_intelligence.watchlists.matching import vulnerability_condition
from threat_intelligence.watchlists.models import WatchlistEntry

HIGH_EPSS = 0.1
UNKNOWN = "unknown"
SEVERITIES = ("critical", "high", "medium", "low", "none", UNKNOWN)


class TimeRange(StrEnum):
    DAY = "24h"
    WEEK = "7d"
    MONTH = "30d"
    QUARTER = "90d"

    @property
    def length(self) -> timedelta:
        return {"24h": timedelta(hours=24), "7d": timedelta(days=7)}.get(
            self.value, timedelta(days=30 if self == TimeRange.MONTH else 90)
        )

    @property
    def bucket(self) -> timedelta:
        return timedelta(hours=1) if self == TimeRange.DAY else timedelta(days=1)


class MetricStatus(StrEnum):
    OK = "ok"
    # Computed, but the range starts before the collected history.
    PARTIAL = "partial"
    # Cannot be computed: the source was never synchronized, or no watchlist exists.
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class Metric:
    key: str
    label: str
    definition: str
    value: int | None
    status: MetricStatus
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Coverage:
    # Publications are complete from here on (start of the collected NVD history).
    catalog_since: datetime | None
    nvd_synced_through: datetime | None
    kev_synced_through: datetime | None
    epss_synced_through: datetime | None


@dataclass(frozen=True, slots=True)
class TrendBucket:
    start: datetime
    # None: the bucket lies before the collected history, so the count is unknown.
    total: int | None
    by_severity: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Overview:
    generated_at: datetime
    range: TimeRange
    start: datetime
    coverage: Coverage
    metrics: list[Metric]
    trend: list[TrendBucket]
    severity_distribution: dict[str, int] | None
    recent_published: list[Vulnerability]
    recent_updated: list[Vulnerability]
    recently_exploited: list[Vulnerability]
    watchlist_matches: list[Vulnerability] | None


def _synced_through(db: Session, source: str) -> datetime | None:
    state = db.get(IngestionSourceState, source)
    return state.synced_through if state else None


def coverage(db: Session) -> Coverage:
    catalog_since = db.scalar(
        select(func.min(IngestionRun.window_start)).where(
            IngestionRun.source == "nvd", IngestionRun.pages_fetched > 0
        )
    )
    return Coverage(
        catalog_since=catalog_since,
        nvd_synced_through=_synced_through(db, "nvd"),
        kev_synced_through=_synced_through(db, "cisa_kev"),
        epss_synced_through=_synced_through(db, "epss"),
    )


def _count(db: Session, *conditions: ColumnElement[bool]) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.is_rejected.is_(False), *conditions)
        )
        or 0
    )


def _published_since(start: datetime) -> ColumnElement[bool]:
    return Vulnerability.published_at >= start


def build_overview(
    db: Session,
    time_range: TimeRange,
    entries: Sequence[WatchlistEntry],
    now: datetime | None = None,
    list_size: int = 8,
) -> Overview:
    now = now or datetime.now(UTC)
    start = now - time_range.length
    cov = coverage(db)
    nvd_known = cov.catalog_since is not None
    kev_known = cov.kev_synced_through is not None
    epss_known = cov.epss_synced_through is not None
    no_nvd = "NVD has not completed a synchronization; publication data comes from NVD."

    def publication_metric(
        key: str, label: str, definition: str, since: datetime, *conditions: ColumnElement[bool]
    ) -> Metric:
        if not nvd_known:
            return Metric(key, label, definition, None, MetricStatus.UNAVAILABLE, no_nvd)
        partial = cov.catalog_since is not None and cov.catalog_since > since
        return Metric(
            key,
            label,
            definition,
            _count(db, _published_since(since), *conditions),
            MetricStatus.PARTIAL if partial else MetricStatus.OK,
            "The range starts before the collected NVD history." if partial else None,
        )

    range_label = {"24h": "24 hours", "7d": "7 days", "30d": "30 days", "90d": "90 days"}[
        time_range.value
    ]
    catalog_total = _count(db)
    metrics = [
        Metric(
            "catalog_total",
            "Vulnerabilities in catalog",
            "All vulnerabilities collected from any source, excluding rejected identifiers. "
            "Coverage depends on the NVD history collected.",
            catalog_total if (nvd_known or kev_known or catalog_total) else None,
            MetricStatus.OK
            if (nvd_known or kev_known or catalog_total)
            else MetricStatus.UNAVAILABLE,
            None
            if (nvd_known or kev_known or catalog_total)
            else "No source has been synchronized.",
        ),
        publication_metric(
            "published_24h",
            "New in 24 hours",
            "Published by the source in the last 24 hours (source publication time).",
            now - timedelta(hours=24),
        ),
        publication_metric(
            "published_7d",
            "New in 7 days",
            "Published by the source in the last 7 days (source publication time).",
            now - timedelta(days=7),
        ),
        publication_metric(
            "critical_in_range",
            f"Critical, last {range_label}",
            "Published in the selected range with a representative CVSS rating of Critical "
            "(newest CVSS version, primary assessor first).",
            start,
            Vulnerability.severity == "critical",
        ),
    ]
    if kev_known:
        kev_ids = select(KevEntry.cve_id).where(KevEntry.removed_at.is_(None))
        metrics.append(
            Metric(
                "kev_total",
                "Known exploited (KEV)",
                "CVEs currently listed in the CISA Known Exploited Vulnerabilities catalog: "
                "confirmed exploitation in the wild.",
                db.scalar(select(func.count()).select_from(kev_ids.subquery())) or 0,
                MetricStatus.OK,
            )
        )
        metrics.append(
            Metric(
                "kev_added_in_range",
                f"Added to KEV, last {range_label}",
                "CVEs CISA added to the KEV catalog in the selected range (by date added; "
                "KEV publishes dates, not times).",
                db.scalar(
                    select(func.count())
                    .select_from(KevEntry)
                    .where(KevEntry.removed_at.is_(None), KevEntry.date_added >= start.date())
                )
                or 0,
                MetricStatus.OK,
            )
        )
    else:
        reason = "CISA KEV has not been synchronized."
        metrics += [
            Metric(
                "kev_total",
                "Known exploited (KEV)",
                "CVEs currently listed in the CISA KEV catalog.",
                None,
                MetricStatus.UNAVAILABLE,
                reason,
            ),
            Metric(
                "kev_added_in_range",
                f"Added to KEV, last {range_label}",
                "CVEs CISA added to the KEV catalog in the selected range.",
                None,
                MetricStatus.UNAVAILABLE,
                reason,
            ),
        ]
    epss_definition = (
        f"Published in the selected range with an EPSS probability of at least "
        f"{HIGH_EPSS:.0%} (predicted exploitation in the next 30 days)."
    )
    if epss_known and nvd_known:
        scored = select(EpssScore.cve_id).where(EpssScore.probability >= HIGH_EPSS)
        metrics.append(
            publication_metric(
                "epss_high_in_range",
                f"EPSS ≥ {HIGH_EPSS:.0%}, last {range_label}",
                epss_definition,
                start,
                Vulnerability.cve_id.in_(scored),
            )
        )
    else:
        metrics.append(
            Metric(
                "epss_high_in_range",
                f"EPSS ≥ {HIGH_EPSS:.0%}, last {range_label}",
                epss_definition,
                None,
                MetricStatus.UNAVAILABLE,
                "FIRST EPSS has not been synchronized." if not epss_known else no_nvd,
            )
        )
    watch_definition = (
        "Published in the selected range and matching your watchlist (CPE identifier or "
        "keyword). A match does not confirm exposure."
    )
    if entries:
        metrics.append(
            publication_metric(
                "watchlist_in_range",
                f"Watchlist matches, last {range_label}",
                watch_definition,
                start,
                vulnerability_condition(entries),
            )
        )
    else:
        metrics.append(
            Metric(
                "watchlist_in_range",
                f"Watchlist matches, last {range_label}",
                watch_definition,
                None,
                MetricStatus.UNAVAILABLE,
                "Your watchlist is empty.",
            )
        )

    in_range = (Vulnerability.is_rejected.is_(False), _published_since(start))
    return Overview(
        generated_at=now,
        range=time_range,
        start=start,
        coverage=cov,
        metrics=metrics,
        trend=_trend(db, time_range, start, now, cov.catalog_since) if nvd_known else [],
        severity_distribution=_severity_distribution(db, start) if nvd_known else None,
        recent_published=_list(
            db,
            select(Vulnerability)
            .where(*in_range)
            .order_by(Vulnerability.published_at.desc(), Vulnerability.canonical_id),
            list_size,
        ),
        recent_updated=_list(
            db,
            select(Vulnerability)
            .where(
                Vulnerability.is_rejected.is_(False),
                Vulnerability.last_modified_at >= start,
                # Show changes to older records, not the records just published.
                Vulnerability.published_at < start,
            )
            .order_by(Vulnerability.last_modified_at.desc(), Vulnerability.canonical_id),
            list_size,
        ),
        recently_exploited=_list(
            db,
            select(Vulnerability)
            .join(KevEntry, KevEntry.cve_id == Vulnerability.cve_id)
            .where(KevEntry.removed_at.is_(None), Vulnerability.is_rejected.is_(False))
            .order_by(KevEntry.date_added.desc(), Vulnerability.canonical_id),
            list_size,
        )
        if kev_known
        else [],
        watchlist_matches=_list(
            db,
            select(Vulnerability)
            .where(*in_range, vulnerability_condition(entries))
            .order_by(Vulnerability.published_at.desc(), Vulnerability.canonical_id),
            list_size,
        )
        if entries
        else None,
    )


def _list(db: Session, statement: Select[Vulnerability], limit: int) -> list[Vulnerability]:
    return list(db.scalars(statement.limit(limit)))


def _severity_distribution(db: Session, start: datetime) -> dict[str, int]:
    rows = db.execute(
        select(Vulnerability.severity, func.count())
        .where(Vulnerability.is_rejected.is_(False), _published_since(start))
        .group_by(Vulnerability.severity)
    ).all()
    counts = dict.fromkeys(SEVERITIES, 0)
    for severity, count in rows:
        counts[severity or UNKNOWN] += count
    return counts


def _floor(value: datetime, bucket: timedelta) -> datetime:
    value = value.astimezone(UTC)
    if bucket == timedelta(hours=1):
        return value.replace(minute=0, second=0, microsecond=0)
    return value.replace(hour=0, minute=0, second=0, microsecond=0)


def _trend(
    db: Session,
    time_range: TimeRange,
    start: datetime,
    now: datetime,
    catalog_since: datetime | None,
) -> list[TrendBucket]:
    """Publications per hour (24 h) or per UTC day, split by representative severity."""
    unit = "hour" if time_range == TimeRange.DAY else "day"
    bucket_column = func.date_trunc(unit, func.timezone("UTC", Vulnerability.published_at))
    rows = db.execute(
        select(bucket_column, Vulnerability.severity, func.count())
        .where(Vulnerability.is_rejected.is_(False), _published_since(start))
        .group_by(bucket_column, Vulnerability.severity)
    ).all()
    counts: dict[datetime, dict[str, int]] = defaultdict(lambda: dict.fromkeys(SEVERITIES, 0))
    for bucket, severity, count in rows:
        counts[bucket.replace(tzinfo=UTC)][severity or UNKNOWN] += count
    step = time_range.bucket
    buckets: list[TrendBucket] = []
    current = _floor(start, step)
    while current <= now:
        # A bucket that ends before the collected history began has an unknown count.
        known = catalog_since is None or current + step > catalog_since
        by_severity = counts.get(current, dict.fromkeys(SEVERITIES, 0))
        buckets.append(
            TrendBucket(
                start=current,
                total=sum(by_severity.values()) if known else None,
                by_severity=by_severity if known else {},
            )
        )
        current += step
    return buckets
