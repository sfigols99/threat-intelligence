// URL state of the vulnerability catalog. The URL is the single source of truth, so every
// filter combination is shareable. Invalid values are dropped rather than sent to the API.

import type { Query } from "@/lib/query";
import { buildQuery } from "@/lib/query";

export type SearchParams = Record<string, string | string[] | undefined>;

export const SEVERITY_FILTERS = ["critical", "high", "medium", "low", "none", "unknown"] as const;
export type SeverityFilter = (typeof SEVERITY_FILTERS)[number];

export const PUBLISHED_PRESETS = { "24h": 1, "7d": 7, "30d": 30, "90d": 90 } as const;
export type PublishedPreset = keyof typeof PUBLISHED_PRESETS;

export const SORT_OPTIONS = {
  "-published_at": "Published (newest first)",
  published_at: "Published (oldest first)",
  "-last_modified_at": "Updated (newest first)",
  last_modified_at: "Updated (oldest first)",
  "-severity": "CVSS score (highest first)",
  severity: "CVSS score (lowest first)",
  "-epss": "EPSS probability (highest first)",
  epss: "EPSS probability (lowest first)",
  "-kev_added": "Added to KEV (newest first)",
  "-canonical_id": "Identifier (descending)",
  canonical_id: "Identifier (ascending)",
} as const;

export const KEV_FILTERS = {
  listed: "Listed in CISA KEV (exploited)",
  not_listed: "Not listed in CISA KEV",
} as const;
export type KevFilter = keyof typeof KEV_FILTERS;

export const EPSS_THRESHOLDS = {
  "0.01": "EPSS ≥ 1%",
  "0.1": "EPSS ≥ 10%",
  "0.5": "EPSS ≥ 50%",
  "0.9": "EPSS ≥ 90%",
} as const;
export type SortOption = keyof typeof SORT_OPTIONS;
export const DEFAULT_SORT: SortOption = "-published_at";

export const PAGE_SIZES = [25, 50, 100] as const;
export const DEFAULT_PAGE_SIZE = 25;
/** The API refuses deeper pages (page * page_size > 10 000). */
export const MAX_RESULT_WINDOW = 10_000;

export type CatalogParams = {
  q?: string;
  severity: SeverityFilter[];
  published?: PublishedPreset;
  published_from?: string;
  published_to?: string;
  modified_from?: string;
  modified_to?: string;
  cvss_min?: string;
  cvss_max?: string;
  source?: string;
  vendor?: string;
  product?: string;
  kev?: KevFilter;
  epss_min?: string;
  watchlist: boolean;
  sort: SortOption;
  page: number;
  page_size: number;
};

function first(value: string | string[] | undefined): string | undefined {
  const item = Array.isArray(value) ? value[0] : value;
  const trimmed = item?.trim();
  return trimmed ? trimmed : undefined;
}

function all(value: string | string[] | undefined): string[] {
  return (Array.isArray(value) ? value : value ? [value] : []).map((v) => v.trim());
}

const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

function dateOnly(value: string | undefined): string | undefined {
  if (!value || !DATE_PATTERN.test(value)) {
    return undefined;
  }
  return Number.isNaN(new Date(`${value}T00:00:00Z`).getTime()) ? undefined : value;
}

function score(value: string | undefined): string | undefined {
  if (!value || !/^\d{1,2}(\.\d)?$/.test(value)) {
    return undefined;
  }
  const number = Number(value);
  return number >= 0 && number <= 10 ? value : undefined;
}

function cpeName(value: string | undefined): string | undefined {
  if (!value || value.length > 255 || /\s/.test(value)) {
    return undefined;
  }
  return value.toLowerCase();
}

function probability(value: string | undefined): string | undefined {
  if (!value || !/^(0(\.\d{1,4})?|1(\.0{1,4})?)$/.test(value)) {
    return undefined;
  }
  return value;
}

function positiveInt(value: string | undefined, fallback: number): number {
  const number = Number(value);
  return Number.isInteger(number) && number >= 1 ? number : fallback;
}

export function parseCatalogParams(searchParams: SearchParams): CatalogParams {
  const q = first(searchParams.q)?.slice(0, 200);
  const severity = all(searchParams.severity).filter((value): value is SeverityFilter =>
    (SEVERITY_FILTERS as readonly string[]).includes(value),
  );
  const published = first(searchParams.published);
  const sort = first(searchParams.sort);
  const source = first(searchParams.source);
  const pageSize = positiveInt(first(searchParams.page_size), DEFAULT_PAGE_SIZE);
  return {
    q,
    severity: [...new Set(severity)],
    published:
      published && published in PUBLISHED_PRESETS ? (published as PublishedPreset) : undefined,
    published_from: dateOnly(first(searchParams.published_from)),
    published_to: dateOnly(first(searchParams.published_to)),
    modified_from: dateOnly(first(searchParams.modified_from)),
    modified_to: dateOnly(first(searchParams.modified_to)),
    cvss_min: score(first(searchParams.cvss_min)),
    cvss_max: score(first(searchParams.cvss_max)),
    source: source && /^[a-z][a-z0-9_-]{0,31}$/.test(source) ? source : undefined,
    vendor: cpeName(first(searchParams.vendor)),
    product: cpeName(first(searchParams.product)),
    kev: ((value) => (value && value in KEV_FILTERS ? (value as KevFilter) : undefined))(
      first(searchParams.kev),
    ),
    epss_min: probability(first(searchParams.epss_min)),
    watchlist: first(searchParams.watchlist) === "true",
    sort: sort && sort in SORT_OPTIONS ? (sort as SortOption) : DEFAULT_SORT,
    page: positiveInt(first(searchParams.page), 1),
    page_size: (PAGE_SIZES as readonly number[]).includes(pageSize) ? pageSize : DEFAULT_PAGE_SIZE,
  };
}

const DAY_MS = 86_400_000;

/** Parameters for GET /api/v1/vulnerabilities. Date-only bounds cover whole UTC days. */
export function toApiQuery(params: CatalogParams, now: Date): Query {
  const presetFrom = params.published
    ? new Date(now.getTime() - PUBLISHED_PRESETS[params.published] * DAY_MS).toISOString()
    : undefined;
  return {
    q: params.q,
    severity: params.severity,
    published_from:
      presetFrom ?? (params.published_from ? `${params.published_from}T00:00:00Z` : undefined),
    published_to:
      params.published || !params.published_to ? undefined : `${params.published_to}T23:59:59Z`,
    modified_from: params.modified_from ? `${params.modified_from}T00:00:00Z` : undefined,
    modified_to: params.modified_to ? `${params.modified_to}T23:59:59Z` : undefined,
    cvss_min: params.cvss_min,
    cvss_max: params.cvss_max,
    source: params.source,
    vendor: params.vendor,
    product: params.product,
    kev: params.kev === "listed" ? true : params.kev === "not_listed" ? false : undefined,
    epss_min: params.epss_min,
    watchlist: params.watchlist || undefined,
    sort: params.sort,
    page: params.page,
    page_size: params.page_size,
  };
}

/** The URL query for these parameters, omitting defaults so links stay short. */
export function toUrlQuery(params: CatalogParams): Query {
  return {
    q: params.q,
    severity: params.severity,
    published: params.published,
    published_from: params.published ? undefined : params.published_from,
    published_to: params.published ? undefined : params.published_to,
    modified_from: params.modified_from,
    modified_to: params.modified_to,
    cvss_min: params.cvss_min,
    cvss_max: params.cvss_max,
    source: params.source,
    vendor: params.vendor,
    product: params.product,
    kev: params.kev,
    epss_min: params.epss_min,
    watchlist: params.watchlist ? "true" : undefined,
    sort: params.sort === DEFAULT_SORT ? undefined : params.sort,
    page: params.page === 1 ? undefined : params.page,
    page_size: params.page_size === DEFAULT_PAGE_SIZE ? undefined : params.page_size,
  };
}

export function catalogHref(params: CatalogParams, changes: Partial<CatalogParams> = {}): string {
  return `/vulnerabilities${buildQuery(toUrlQuery({ ...params, ...changes }))}`;
}

export type ActiveFilter = { key: string; label: string; href: string };

const PRESET_LABELS: Record<PublishedPreset, string> = {
  "24h": "last 24 hours",
  "7d": "last 7 days",
  "30d": "last 30 days",
  "90d": "last 90 days",
};

/** Applied filters as removable chips. Removing a filter returns to the first page. */
export function activeFilters(params: CatalogParams): ActiveFilter[] {
  const base = { ...params, page: 1 };
  const filters: ActiveFilter[] = [];
  const add = (key: string, label: string, changes: Partial<CatalogParams>) =>
    filters.push({ key, label, href: catalogHref(base, changes) });

  if (params.q) add("q", `Search: ${params.q}`, { q: undefined });
  if (params.watchlist) add("watchlist", "Matches my watchlist", { watchlist: false });
  for (const value of params.severity) {
    add(`severity-${value}`, `Severity: ${value}`, {
      severity: params.severity.filter((item) => item !== value),
    });
  }
  if (params.published) {
    add("published", `Published: ${PRESET_LABELS[params.published]}`, { published: undefined });
  }
  if (!params.published && params.published_from) {
    add("published_from", `Published from ${params.published_from}`, { published_from: undefined });
  }
  if (!params.published && params.published_to) {
    add("published_to", `Published to ${params.published_to}`, { published_to: undefined });
  }
  if (params.modified_from) {
    add("modified_from", `Updated from ${params.modified_from}`, { modified_from: undefined });
  }
  if (params.modified_to) {
    add("modified_to", `Updated to ${params.modified_to}`, { modified_to: undefined });
  }
  if (params.cvss_min) add("cvss_min", `CVSS ≥ ${params.cvss_min}`, { cvss_min: undefined });
  if (params.cvss_max) add("cvss_max", `CVSS ≤ ${params.cvss_max}`, { cvss_max: undefined });
  if (params.source) add("source", `Source: ${params.source}`, { source: undefined });
  if (params.vendor) add("vendor", `Vendor: ${params.vendor}`, { vendor: undefined });
  if (params.product) add("product", `Product: ${params.product}`, { product: undefined });
  if (params.kev) add("kev", KEV_FILTERS[params.kev], { kev: undefined });
  if (params.epss_min) {
    const label =
      EPSS_THRESHOLDS[params.epss_min as keyof typeof EPSS_THRESHOLDS] ??
      `EPSS ≥ ${Number(params.epss_min) * 100}%`;
    add("epss_min", label, { epss_min: undefined });
  }
  return filters;
}

/** Last page that the API will serve for this page size and result count. */
export function lastPage(total: number, pageSize: number): number {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return Math.min(pages, Math.floor(MAX_RESULT_WINDOW / pageSize));
}
