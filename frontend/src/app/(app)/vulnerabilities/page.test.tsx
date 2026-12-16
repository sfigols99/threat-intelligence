import { render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { SourceStatus, VulnerabilityPage, VulnerabilitySummary } from "@/lib/api-types";

// The page is an async server component: its API calls are replaced with fixed results
// and the returned element tree is rendered as the browser would receive it.
const api = vi.hoisted(() => ({
  vulnerabilities: { items: [], page: 1, page_size: 25, total: 0 } as VulnerabilityPage,
  sources: [] as SourceStatus[],
}));

vi.mock("@/lib/server-api", () => ({
  getVulnerabilities: async () => ({ kind: "ok", data: api.vulnerabilities }),
  getSources: async () => ({ kind: "ok", data: api.sources }),
  requireSession: <T,>(result: T) => result,
}));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));

import VulnerabilitiesPage from "./page";

const NOW = new Date();
const HOUR_AGO = new Date(NOW.getTime() - 3_600_000).toISOString();

function source(overrides: Partial<SourceStatus>): SourceStatus {
  return {
    source: "nvd",
    display_name: "NIST NVD",
    kind: "vulnerabilities",
    description: "CVE records.",
    enable_variable: "TI_NVD_ENABLED",
    enabled: false,
    status: "never_run",
    freshness: "unknown",
    synced_through: null,
    sync_interval_seconds: 7200,
    stale_after_seconds: 14400,
    last_attempt_at: null,
    last_success_at: null,
    last_failure_at: null,
    consecutive_failures: 0,
    record_count: 0,
    last_run: null,
    attribution: "Attribution.",
    terms_url: "https://example.org/terms",
    ...overrides,
  };
}

const NVD_DISABLED = source({});
const KEV_FRESH = source({
  source: "cisa_kev",
  display_name: "CISA Known Exploited Vulnerabilities",
  kind: "enrichment",
  enable_variable: "TI_KEV_ENABLED",
  enabled: true,
  status: "succeeded",
  freshness: "fresh",
  synced_through: HOUR_AGO,
  sync_interval_seconds: 86_400,
  stale_after_seconds: 172_800,
  last_attempt_at: HOUR_AGO,
  last_success_at: HOUR_AGO,
  record_count: 1,
});
const EPSS_DISABLED = source({
  source: "epss",
  display_name: "FIRST EPSS",
  kind: "enrichment",
  enable_variable: "TI_EPSS_ENABLED",
});
// An enabled, fresh news feed: it never adds catalog records, so it must not count.
const FEED_FRESH = source({
  source: "nodejs_security",
  display_name: "Node.js security releases",
  kind: "feed",
  enable_variable: "TI_FEEDS",
  enabled: true,
  status: "succeeded",
  freshness: "fresh",
  synced_through: HOUR_AGO,
  last_attempt_at: HOUR_AGO,
  last_success_at: HOUR_AGO,
  record_count: 10,
});

// A CVE known only from KEV: no NVD record, so no CVSS assessment or products.
const KEV_ONLY: VulnerabilitySummary = {
  canonical_id: "CVE-2002-0367",
  cve_id: "CVE-2002-0367",
  title: "Microsoft Windows Privilege Escalation Vulnerability",
  description: "Privilege escalation through the debugging subsystem.",
  published_at: null,
  last_modified_at: HOUR_AGO,
  rejected: false,
  severity: null,
  sources: ["cisa_kev"],
  products: [],
  products_total: 0,
  kev: {
    vulnerability_name: "Microsoft Windows Privilege Escalation Vulnerability",
    date_added: "2022-03-03",
    due_date: "2022-03-24",
    known_ransomware_use: true,
  },
  epss: null,
  watchlist_match: false,
  first_seen_at: HOUR_AGO,
  updated_at: HOUR_AGO,
};

async function renderPage() {
  render(await VulnerabilitiesPage({ searchParams: Promise.resolve({}) }));
}

beforeEach(() => {
  api.vulnerabilities = { items: [KEV_ONLY], page: 1, page_size: 25, total: 1 };
  api.sources = [NVD_DISABLED, KEV_FRESH, EPSS_DISABLED, FEED_FRESH];
});

describe("VulnerabilitiesPage freshness", () => {
  it("lists KEV records without a disabled-source warning while NVD is disabled", async () => {
    await renderPage();

    const row = screen.getByTestId("vulnerability-row");
    expect(within(row).getByRole("link", { name: "CVE-2002-0367" })).toHaveAttribute(
      "href",
      "/vulnerabilities/CVE-2002-0367",
    );
    expect(screen.queryByText("No intelligence source is enabled")).not.toBeInTheDocument();
    expect(screen.queryByText(/will stay empty/)).not.toBeInTheDocument();
    expect(screen.queryByText(/may be incomplete/)).not.toBeInTheDocument();
  });

  it("reports a KEV source that has not completed a synchronization", async () => {
    api.sources = [
      NVD_DISABLED,
      { ...KEV_FRESH, status: "never_run", freshness: "unknown", synced_through: null },
      EPSS_DISABLED,
      FEED_FRESH,
    ];
    api.vulnerabilities = { items: [], page: 1, page_size: 25, total: 0 };

    await renderPage();

    const notice = screen.getByRole("status");
    expect(notice).toHaveTextContent("The catalog may be incomplete");
    expect(notice).toHaveTextContent(
      "CISA Known Exploited Vulnerabilities has not completed a synchronization yet",
    );
    expect(notice).not.toHaveTextContent("No intelligence source is enabled");
  });

  it("warns when every source that adds catalog records is disabled", async () => {
    api.sources = [NVD_DISABLED, { ...KEV_FRESH, enabled: false }, EPSS_DISABLED, FEED_FRESH];

    await renderPage();

    const notice = screen.getByRole("status");
    expect(notice).toHaveTextContent("No intelligence source is enabled");
    expect(notice).toHaveTextContent("The catalog will stay empty until a source is enabled");
  });
});
