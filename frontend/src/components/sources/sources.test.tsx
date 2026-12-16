import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { RunStatusBadge, runSummary, triggerLabel } from "@/components/sources/run-status";
import { FreshnessNotice } from "@/components/sources/freshness-notice";
import { SourceHealthList } from "@/components/sources/source-health";
import type { IngestionRun, SourceStatus } from "@/lib/api-types";

const NOW = new Date("2026-12-15T12:00:00Z");

const RUN: IngestionRun = {
  id: "r1",
  trigger: "scheduled",
  status: "partially_succeeded",
  started_at: "2026-12-15T10:00:00Z",
  finished_at: "2026-12-15T10:02:00Z",
  duration_ms: 120_000,
  window_start: null,
  window_end: null,
  pages_fetched: 2,
  records_processed: 1500,
  records_created: 12,
  records_updated: 3,
  records_unchanged: 1483,
  records_failed: 2,
  more_work_remaining: false,
  error_code: null,
  error_message: null,
  failure_samples: [],
};

function source(overrides: Partial<SourceStatus>): SourceStatus {
  return {
    source: "nvd",
    display_name: "NIST NVD",
    kind: "vulnerabilities",
    description: "CVE records.",
    enable_variable: "TI_NVD_ENABLED",
    enabled: true,
    status: "succeeded",
    freshness: "fresh",
    synced_through: "2026-12-15T10:00:00Z",
    sync_interval_seconds: 7200,
    stale_after_seconds: 14400,
    last_attempt_at: "2026-12-15T10:00:00Z",
    last_success_at: "2026-12-15T10:02:00Z",
    last_failure_at: null,
    consecutive_failures: 0,
    record_count: 100,
    last_run: RUN,
    attribution: "Attribution.",
    terms_url: "https://example.org/terms",
    ...overrides,
  };
}

describe("run presentation", () => {
  it("summarizes committed run statistics", () => {
    expect(runSummary(RUN)).toBe("1,500 processed · 12 new · 3 updated · 2 failed");
    expect(triggerLabel("continuation")).toBe("Continuation");
    render(<RunStatusBadge status="partially_succeeded" />);
    expect(screen.getByText("Partially succeeded")).toBeInTheDocument();
  });
});

describe("FreshnessNotice", () => {
  it("is silent while every enabled source is fresh", () => {
    const { container } = render(<FreshnessNotice sources={[source({})]} now={NOW} subject="The catalog" />);
    expect(container).toBeEmptyDOMElement();
  });

  it("warns about stale, never-synchronized and failing sources", () => {
    render(
      <FreshnessNotice
        sources={[
          source({ freshness: "stale", synced_through: "2026-12-12T12:00:00Z" }),
          source({ source: "cisa_kev", display_name: "CISA KEV", freshness: "unknown" }),
        ]}
        now={NOW}
        subject="The catalog"
      />,
    );
    const notice = screen.getByRole("status");
    expect(notice).toHaveTextContent("The catalog may be incomplete");
    expect(notice).toHaveTextContent("NIST NVD is stale (data complete up to 3 d ago)");
    expect(notice).toHaveTextContent("CISA KEV has not completed a synchronization yet");
    expect(screen.getByRole("link", { name: "Check source status" })).toHaveAttribute("href", "/sources");
  });

  it("explains when no source is enabled", () => {
    render(<FreshnessNotice sources={[source({ enabled: false })]} now={NOW} subject="The feed" />);
    expect(screen.getByRole("status")).toHaveTextContent("No intelligence source is enabled");
  });
});

describe("SourceHealthList", () => {
  it("links each enabled source to its detail with its health", () => {
    render(
      <SourceHealthList
        sources={[
          source({}),
          source({ source: "epss", display_name: "EPSS", enabled: false, record_count: 0 }),
          source({ source: "cisa_kev", display_name: "KEV", status: "failed", consecutive_failures: 2 }),
        ]}
        now={NOW}
      />,
    );
    expect(screen.getByRole("link", { name: "NVD" })).toHaveAttribute("href", "/sources/nvd");
    expect(screen.queryByRole("link", { name: "FIRST EPSS" })).not.toBeInTheDocument();
    expect(screen.getByText("Up to date")).toBeInTheDocument();
    expect(screen.getByText("Last run did not finish")).toBeInTheDocument();
  });
});
