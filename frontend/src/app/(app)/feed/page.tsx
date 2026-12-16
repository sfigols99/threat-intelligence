import { NewspaperIcon, SearchXIcon } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { Pagination } from "@/components/catalog/pagination";
import { FeedFilters } from "@/components/feed/feed-filters";
import { FeedAttributions, FeedItemCard } from "@/components/feed/feed-item";
import { PageHeader } from "@/components/layout/page-header";
import { FreshnessNotice } from "@/components/sources/freshness-notice";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { Button } from "@/components/ui/button";
import type { SearchParams } from "@/lib/catalog-params";
import { FEED_PAGE_SIZE, feedHref, parseFeedParams, toFeedApiQuery } from "@/lib/feed-params";
import { getFeed, getSources, requireSession } from "@/lib/server-api";

export const metadata: Metadata = { title: "Intelligence Feed" };

const MAX_PAGES = Math.floor(10_000 / FEED_PAGE_SIZE);

export default async function FeedPage({ searchParams }: { searchParams: Promise<SearchParams> }) {
  const params = parseFeedParams(await searchParams);
  const now = new Date();
  const [result, sources] = await Promise.all([
    getFeed(toFeedApiQuery(params, now)).then(requireSession),
    getSources().then(requireSession),
  ]);
  const feedSources = sources.kind === "ok" ? sources.data.filter((s) => s.kind === "feed") : [];
  const filtered =
    Boolean(params.q || params.source || params.period || params.cve || params.watchlist) ||
    params.category.length > 0;

  return (
    <>
      <PageHeader
        title="Intelligence Feed"
        description="Security advisories, vendor announcements, threat reports and news from vetted public feeds. Each item links to its original source; only what the source's terms allow is stored."
      />
      <FreshnessNotice sources={feedSources} now={now} subject="The feed" />
      <FeedFilters
        key={feedHref(params, { page: 1 })}
        params={params}
        sources={feedSources
          .filter((source) => source.enabled || source.record_count > 0)
          .map((source) => ({ source: source.source, name: source.display_name }))}
      />
      {params.cve ? (
        <p className="text-sm">
          Showing items that mention <span className="font-mono">{params.cve}</span>.{" "}
          <Link href={feedHref(params, { cve: undefined, page: 1 })} className="text-primary hover:underline">
            Show all items
          </Link>
        </p>
      ) : null}
      {result.kind !== "ok" ? (
        <ErrorState title="The feed could not be loaded" />
      ) : result.data.total === 0 ? (
        filtered ? (
          <EmptyState
            icon={SearchXIcon}
            title="No items match these filters"
            action={
              <Button asChild size="sm" variant="outline">
                <Link href="/feed">Clear filters</Link>
              </Button>
            }
          />
        ) : (
          <EmptyState
            icon={NewspaperIcon}
            title="No intelligence items yet"
            description="Items appear after an enabled feed has been synchronized. Enable feeds with TI_FEEDS; see Intelligence Sources."
          />
        )
      ) : (
        <section aria-label="Feed items" className="grid gap-2">
          {result.data.items.map((item) => (
            <FeedItemCard key={item.id} item={item} now={now} />
          ))}
          <Pagination
            page={result.data.page}
            pageSize={result.data.page_size}
            total={result.data.total}
            lastPage={Math.min(MAX_PAGES, Math.max(1, Math.ceil(result.data.total / FEED_PAGE_SIZE)))}
            href={(page) => feedHref(params, { page: Math.max(1, page) })}
            label="stories"
          />
          <FeedAttributions items={result.data.items} />
        </section>
      )}
    </>
  );
}
