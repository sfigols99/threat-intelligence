import { SearchXIcon, ShieldAlertIcon } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { ActiveFilters } from "@/components/catalog/active-filters";
import { CatalogFilters } from "@/components/catalog/catalog-filters";
import { Pagination } from "@/components/catalog/pagination";
import { VulnerabilityTable } from "@/components/catalog/vulnerability-table";
import { PageHeader } from "@/components/layout/page-header";
import { FreshnessNotice } from "@/components/sources/freshness-notice";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { Notice } from "@/components/states/notice";
import { Button } from "@/components/ui/button";
import {
  activeFilters,
  catalogHref,
  lastPage,
  MAX_RESULT_WINDOW,
  parseCatalogParams,
  toApiQuery,
  toUrlQuery,
  type SearchParams,
} from "@/lib/catalog-params";
import { formatCount } from "@/lib/format";
import { buildQuery } from "@/lib/query";
import { getSources, getVulnerabilities, requireSession } from "@/lib/server-api";

export const metadata: Metadata = { title: "Vulnerabilities" };

// Sources whose synchronization adds records to the catalog, and so decide its freshness.
// CISA KEV is an enrichment source but also projects every listed CVE into the catalog;
// EPSS only scores CVEs that are already there, and feeds carry news, not records.
const RECORD_SOURCES = new Set(["nvd", "cisa_kev"]);

export default async function VulnerabilitiesPage({
  searchParams,
}: {
  searchParams: Promise<SearchParams>;
}) {
  const params = parseCatalogParams(await searchParams);
  const now = new Date();
  const [result, sources] = await Promise.all([
    getVulnerabilities(toApiQuery(params, now)).then(requireSession),
    getSources().then(requireSession),
  ]);
  const sourceList = sources.kind === "ok" ? sources.data : [];
  const filters = activeFilters(params);
  const formKey = buildQuery(toUrlQuery({ ...params, page: 1 }));

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description="Search and filter the local vulnerability catalog. Severity is the official CVSS assessment chosen to represent each record; every assessment is shown on the detail page."
      />
      <FreshnessNotice
        sources={sourceList.filter((source) => RECORD_SOURCES.has(source.source))}
        now={now}
        subject="The catalog"
      />
      <CatalogFilters
        key={formKey}
        params={params}
        sources={sourceList.map((source) => source.source)}
      />
      <ActiveFilters filters={filters} clearHref="/vulnerabilities" />
      {result.kind === "ok" ? (
        <Results
          page={result.data}
          params={params}
          now={now}
          hasFilters={filters.length > 0}
        />
      ) : result.kind === "error" && result.status === 422 ? (
        <ErrorState
          title="These filters are not valid"
          description="Check the dates and score ranges (a start must not be after its end), or clear the filters."
          action={
            <Button asChild size="sm" variant="outline">
              <Link href="/vulnerabilities">Clear filters</Link>
            </Button>
          }
        />
      ) : (
        <ErrorState title="The catalog could not be loaded" />
      )}
    </>
  );
}

function Results({
  page,
  params,
  now,
  hasFilters,
}: {
  page: import("@/lib/api-types").VulnerabilityPage;
  params: ReturnType<typeof parseCatalogParams>;
  now: Date;
  hasFilters: boolean;
}) {
  if (page.total === 0) {
    return hasFilters ? (
      <EmptyState
        icon={SearchXIcon}
        title="No vulnerabilities match these filters"
        description="Remove a filter or widen the date range. Unscored vulnerabilities are excluded by CVSS range filters."
        action={
          <Button asChild size="sm" variant="outline">
            <Link href="/vulnerabilities">Clear filters</Link>
          </Button>
        }
      />
    ) : (
      <EmptyState
        icon={ShieldAlertIcon}
        title="The catalog is empty"
        description="No vulnerability records have been collected yet. Records appear after the first successful synchronization of an enabled source; check Intelligence Sources."
      />
    );
  }
  const last = lastPage(page.total, page.page_size);
  return (
    <div className="grid gap-3">
      <div className="overflow-hidden rounded-lg border bg-card">
        <VulnerabilityTable
          items={page.items}
          now={now}
          caption={`Vulnerabilities, page ${page.page}`}
        />
      </div>
      {page.total > MAX_RESULT_WINDOW ? (
        <Notice>
          {formatCount(page.total)} records match. Only the first {formatCount(MAX_RESULT_WINDOW)}{" "}
          can be paged through; narrow the filters to see the rest.
        </Notice>
      ) : null}
      <Pagination
        page={page.page}
        pageSize={page.page_size}
        total={page.total}
        lastPage={last}
        href={(target) => catalogHref(params, { page: Math.min(Math.max(1, target), last) })}
        label="vulnerabilities"
      />
    </div>
  );
}
