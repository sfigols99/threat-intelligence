import type { Metadata } from "next";
import Link from "next/link";

import { MetricTile } from "@/components/dashboard/metric-tile";
import { parseRange, RangeSelector, RANGES } from "@/components/dashboard/range-selector";
import { SeverityDistribution } from "@/components/dashboard/severity-distribution";
import { TrendChart } from "@/components/dashboard/trend-chart";
import { CompactVulnerabilityList } from "@/components/dashboard/vulnerability-list";
import { FeedItemCard } from "@/components/feed/feed-item";
import { PageHeader } from "@/components/layout/page-header";
import { FreshnessNotice } from "@/components/sources/freshness-notice";
import { SourceHealthList } from "@/components/sources/source-health";
import { ErrorState } from "@/components/states/error-state";
import { Notice } from "@/components/states/notice";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { Dashboard, DashboardMetric } from "@/lib/api-types";
import type { SearchParams } from "@/lib/catalog-params";
import { formatDate, formatDateTime } from "@/lib/format";
import { getDashboard, requireSession } from "@/lib/server-api";

export const metadata: Metadata = { title: "Overview" };

// Catalog links that reproduce each metric (where the catalog has the same filter).
function metricHref(metric: DashboardMetric, range: string): string | undefined {
  switch (metric.key) {
    case "catalog_total":
      return "/vulnerabilities";
    case "published_24h":
      return "/vulnerabilities?published=24h";
    case "published_7d":
      return "/vulnerabilities?published=7d";
    case "critical_in_range":
      return `/vulnerabilities?severity=critical&published=${range}`;
    case "kev_total":
      return "/vulnerabilities?kev=listed&sort=-kev_added";
    case "epss_high_in_range":
      return `/vulnerabilities?epss_min=0.1&published=${range}&sort=-epss`;
    case "watchlist_in_range":
      return `/vulnerabilities?watchlist=true&published=${range}`;
    default:
      return undefined;
  }
}

function Panel({
  title,
  description,
  action,
  children,
  className,
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <Card className={className}>
      <CardHeader className="flex flex-wrap items-start justify-between gap-2">
        <div className="grid gap-1">
          <CardTitle>
            <h2>{title}</h2>
          </CardTitle>
          {description ? <p className="text-xs text-muted-foreground">{description}</p> : null}
        </div>
        {action}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

function ViewAll({ href, label = "View all" }: { href: string; label?: string }) {
  return (
    <Link href={href} className="text-xs text-primary underline-offset-4 hover:underline">
      {label}
    </Link>
  );
}

export default async function OverviewPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const range = parseRange((await searchParams).range);
  const result = requireSession(await getDashboard(range));
  const now = new Date();

  return (
    <>
      <PageHeader
        title="Overview"
        description={
          result.kind === "ok"
            ? `What changed in the last ${RANGES[range]}. Generated ${formatDateTime(result.data.generated_at)}.`
            : undefined
        }
        actions={<RangeSelector current={range} />}
      />
      {result.kind === "ok" ? (
        <Overview data={result.data} now={now} />
      ) : (
        <ErrorState title="The overview could not be loaded" />
      )}
    </>
  );
}

function Overview({ data, now }: { data: Dashboard; now: Date }) {
  const metrics = data.metrics;
  const preset = data.range;
  const recordSources = data.sources.filter((source) => source.kind !== "feed");
  return (
    <>
      <FreshnessNotice sources={recordSources} now={now} subject="Today's overview" />
      {data.coverage.catalog_since ? (
        <p className="-mt-2 text-xs text-muted-foreground">
          Catalog history from {formatDate(data.coverage.catalog_since)} (NVD changes collected
          since then); data complete up to {formatDateTime(data.coverage.nvd_synced_through) ?? "unknown"}.
        </p>
      ) : null}

      <section aria-label="Key metrics" className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {metrics.map((metric) => (
          <MetricTile
            key={metric.key}
            metric={metric}
            href={metricHref(metric, data.range)}
            emphasis={metric.key === "kev_added_in_range"}
          />
        ))}
      </section>

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel
          title="Publication trend"
          description={`Vulnerabilities published per ${data.trend.bucket} (UTC), last ${RANGES[data.range]}`}
          className="xl:col-span-2"
        >
          {data.trend.buckets.length ? (
            <TrendChart buckets={data.trend.buckets} bucket={data.trend.bucket} />
          ) : (
            <p className="text-sm text-muted-foreground">
              Unavailable: NVD has not completed a synchronization, so publication dates are not
              known yet.
            </p>
          )}
        </Panel>
        <Panel title="Severity distribution" description={`Published in the last ${RANGES[data.range]}`}>
          {data.severity_distribution ? (
            <SeverityDistribution counts={data.severity_distribution} published={preset} />
          ) : (
            <p className="text-sm text-muted-foreground">
              Unavailable until NVD has completed a synchronization.
            </p>
          )}
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="Actively exploited"
          description="Most recent additions to the CISA Known Exploited Vulnerabilities catalog"
          action={<ViewAll href="/vulnerabilities?kev=listed&sort=-kev_added" />}
        >
          {data.metrics.find((m) => m.key === "kev_total")?.status === "unavailable" ? (
            <Notice>CISA KEV has not been synchronized, so exploitation status is unknown.</Notice>
          ) : (
            <CompactVulnerabilityList
              items={data.recently_exploited}
              now={now}
              time={(item) => ({ value: item.kev?.date_added ?? null, label: "added" })}
              empty="No KEV-listed vulnerability is in the catalog."
            />
          )}
        </Panel>
        <Panel
          title="Your watchlist"
          description={`Published in the last ${RANGES[data.range]} and matching what you follow`}
          action={
            data.watchlist_matches !== null ? (
              <ViewAll href={`/vulnerabilities?watchlist=true&published=${preset}`} />
            ) : null
          }
        >
          {data.watchlist_matches === null ? (
            <p className="text-sm text-muted-foreground">
              You are not following any technology.{" "}
              <Link href="/watchlist" className="text-primary hover:underline">
                Build your watchlist
              </Link>{" "}
              to see relevant vulnerabilities first.
            </p>
          ) : (
            <CompactVulnerabilityList
              items={data.watchlist_matches}
              now={now}
              time={(item) => ({ value: item.published_at, label: "published" })}
              empty="Nothing published in this range matches your watchlist."
            />
          )}
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="Recently published"
          action={<ViewAll href={`/vulnerabilities?published=${preset}`} />}
        >
          <CompactVulnerabilityList
            items={data.recent_published}
            now={now}
            time={(item) => ({ value: item.published_at, label: "published" })}
            empty={`No vulnerability was published in the last ${RANGES[data.range]}.`}
          />
        </Panel>
        <Panel
          title="Recently updated"
          description="Older records whose source changed them in the range"
          action={<ViewAll href="/vulnerabilities?sort=-last_modified_at" />}
        >
          <CompactVulnerabilityList
            items={data.recent_updated}
            now={now}
            time={(item) => ({ value: item.last_modified_at, label: "updated" })}
            empty="No older record was updated in this range."
          />
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel
          title="Latest intelligence"
          description="Advisories, vendor announcements and news"
          action={<ViewAll href="/feed" />}
          className="lg:col-span-2"
        >
          {data.intelligence.length ? (
            <div className="divide-y">
              {data.intelligence.map((item) => (
                <FeedItemCard key={item.id} item={item} now={now} compact />
              ))}
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              No intelligence items yet. Enable feeds with TI_FEEDS.
            </p>
          )}
        </Panel>
        <Panel title="Source health" description="Freshness of each enabled source">
          <SourceHealthList sources={data.sources} now={now} />
        </Panel>
      </div>
    </>
  );
}
