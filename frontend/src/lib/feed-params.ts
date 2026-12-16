// URL state of the intelligence feed. Invalid values are dropped, defaults are omitted.

import type { FeedCategory } from "@/lib/api-types";
import type { SearchParams } from "@/lib/catalog-params";
import { buildQuery, type Query } from "@/lib/query";

export const FEED_CATEGORIES: Record<FeedCategory, string> = {
  advisory: "Advisories",
  vendor: "Vendor announcements",
  threat: "Threats",
  incident: "Incidents",
  news: "News",
};

export const FEED_PERIODS = { "24h": 1, "7d": 7, "30d": 30 } as const;
export type FeedPeriod = keyof typeof FEED_PERIODS;
export const FEED_PAGE_SIZE = 25;

export type FeedParams = {
  q?: string;
  category: FeedCategory[];
  source?: string;
  period?: FeedPeriod;
  cve?: string;
  watchlist: boolean;
  page: number;
};

function first(value: string | string[] | undefined): string | undefined {
  const item = (Array.isArray(value) ? value[0] : value)?.trim();
  return item ? item : undefined;
}

export function parseFeedParams(searchParams: SearchParams): FeedParams {
  const raw = searchParams.category;
  const categories = (Array.isArray(raw) ? raw : raw ? [raw] : []).filter(
    (value): value is FeedCategory => value in FEED_CATEGORIES,
  );
  const source = first(searchParams.source);
  const period = first(searchParams.period);
  const cve = first(searchParams.cve)?.toUpperCase();
  const page = Number(first(searchParams.page));
  return {
    q: first(searchParams.q)?.slice(0, 200),
    category: [...new Set(categories)],
    source: source && /^[a-z][a-z0-9_-]{0,31}$/.test(source) ? source : undefined,
    period: period && period in FEED_PERIODS ? (period as FeedPeriod) : undefined,
    cve: cve && /^CVE-\d{4}-\d{4,19}$/.test(cve) ? cve : undefined,
    watchlist: first(searchParams.watchlist) === "true",
    page: Number.isInteger(page) && page >= 1 && page <= 400 ? page : 1,
  };
}

export function toFeedApiQuery(params: FeedParams, now: Date): Query {
  return {
    q: params.q,
    category: params.category,
    source: params.source ? [params.source] : undefined,
    published_from: params.period
      ? new Date(now.getTime() - FEED_PERIODS[params.period] * 86_400_000).toISOString()
      : undefined,
    cve: params.cve,
    watchlist: params.watchlist || undefined,
    page: params.page,
    page_size: FEED_PAGE_SIZE,
  };
}

export function feedHref(params: FeedParams, changes: Partial<FeedParams> = {}): string {
  const next = { ...params, ...changes };
  return `/feed${buildQuery({
    q: next.q,
    category: next.category,
    source: next.source,
    period: next.period,
    cve: next.cve,
    watchlist: next.watchlist ? "true" : undefined,
    page: next.page > 1 ? next.page : undefined,
  })}`;
}
