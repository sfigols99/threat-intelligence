import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { MetricTile } from "@/components/dashboard/metric-tile";
import { parseRange, RangeSelector } from "@/components/dashboard/range-selector";
import { SeverityDistribution } from "@/components/dashboard/severity-distribution";
import { bucketLabel, niceMax, TrendChart } from "@/components/dashboard/trend-chart";
import { sourceHealth } from "@/components/sources/source-health";
import type { DashboardMetric, SourceStatus, TrendBucket } from "@/lib/api-types";

const METRIC: DashboardMetric = {
  key: "published_7d",
  label: "New in 7 days",
  definition: "Published by the source in the last 7 days (source publication time).",
  value: 1234,
  status: "ok",
  reason: null,
};

describe("MetricTile", () => {
  it("shows the value and explains the definition on demand", async () => {
    render(<MetricTile metric={METRIC} href="/vulnerabilities?published=7d" />);

    expect(screen.getByRole("link", { name: "1,234" })).toHaveAttribute(
      "href",
      "/vulnerabilities?published=7d",
    );
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: 'How "New in 7 days" is calculated' }));
    expect(await screen.findByText(METRIC.definition)).toBeInTheDocument();
  });

  it("renders unavailable metrics as a dash with the reason, never as zero", () => {
    render(
      <MetricTile
        metric={{ ...METRIC, value: null, status: "unavailable", reason: "NVD has not completed a synchronization." }}
      />,
    );
    const tile = screen.getByTestId("metric-published_7d");
    expect(tile).toHaveAttribute("data-status", "unavailable");
    expect(within(tile).getByText("—")).toBeInTheDocument();
    expect(within(tile).queryByText("0")).not.toBeInTheDocument();
    expect(within(tile).getAllByText(/NVD has not completed/).length).toBeGreaterThan(0);
  });

  it("marks partial coverage", () => {
    render(<MetricTile metric={{ ...METRIC, status: "partial", reason: "Range starts early." }} />);
    expect(screen.getByText("Partial")).toHaveAttribute("title", "Range starts early.");
  });
});

const BUCKETS: TrendBucket[] = [
  { start: "2026-12-12T00:00:00Z", total: null, by_severity: {} },
  { start: "2026-12-13T00:00:00Z", total: 0, by_severity: { critical: 0 } },
  { start: "2026-12-14T00:00:00Z", total: 5, by_severity: { critical: 2, high: 3 } },
];

describe("TrendChart", () => {
  it("draws unknown buckets as unknown and lists every value in a table", () => {
    render(<TrendChart buckets={BUCKETS} bucket="day" />);

    const buckets = screen.getAllByTestId("trend-bucket");
    expect(buckets[0]).toHaveAttribute("data-unknown", "true");
    expect(buckets[1]).not.toHaveAttribute("data-unknown");
    expect(screen.getByText(/1 days before the collected NVD history/)).toBeInTheDocument();
    const table = screen.getByRole("table", { name: "Publications per day by severity" });
    const rows = within(table).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("Unknown");
    expect(rows[3]).toHaveTextContent("5");
  });

  it("reads buckets with the keyboard; values lead the tooltip", () => {
    render(<TrendChart buckets={BUCKETS} bucket="day" />);
    const chart = screen.getByRole("group", { name: /Publications per day: 5 in total/ });

    fireEvent.keyDown(chart, { key: "End" });
    const tooltip = screen.getByRole("status");
    expect(tooltip).toHaveTextContent("Dec 14, 2026 (UTC)");
    expect(tooltip).toHaveTextContent("5 published");
    expect(tooltip).toHaveTextContent("Critical2");

    fireEvent.keyDown(chart, { key: "Home" });
    expect(screen.getByRole("status")).toHaveTextContent("No data: before the collected history");
  });

  it.each([
    [0, 1],
    [7, 10],
    [11, 20],
    [130, 200],
    [480, 500],
  ])("niceMax(%s) = %s", (value, expected) => {
    expect(niceMax(value)).toBe(expected);
  });

  it("labels hourly buckets in UTC", () => {
    expect(bucketLabel("2026-12-15T07:00:00Z", "hour")).toBe("07:00");
  });
});

describe("SeverityDistribution", () => {
  it("lists every severity with count and share, including unknown", () => {
    render(
      <SeverityDistribution
        counts={{ critical: 1, high: 2, medium: 0, low: 0, none: 0, unknown: 1 }}
        published="7d"
      />,
    );
    const list = screen.getByRole("list", { name: "Publications by severity" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(6);
    expect(within(list).getByRole("link", { name: "Unknown" })).toHaveAttribute(
      "href",
      "/vulnerabilities?severity=unknown&published=7d",
    );
    expect(list).toHaveTextContent("250%");
    expect(screen.getByText(/it is not low severity/)).toBeInTheDocument();
  });
});

describe("range and health helpers", () => {
  it("defaults to 7 days and marks the current range", () => {
    expect(parseRange(undefined)).toBe("7d");
    expect(parseRange("1y")).toBe("7d");
    expect(parseRange("90d")).toBe("90d");
    render(<RangeSelector current="30d" />);
    expect(screen.getByRole("link", { name: "Last 30 days" })).toHaveAttribute("aria-current", "page");
  });

  it.each([
    [{ enabled: false }, "disabled"],
    [{ status: "failed" }, "failing"],
    [{ freshness: "stale" }, "stale"],
    [{ freshness: "unknown", status: "never_run" }, "unknown"],
    [{}, "fresh"],
  ] as const)("sourceHealth(%o) = %s", (overrides, expected) => {
    const source = {
      enabled: true,
      status: "succeeded",
      freshness: "fresh",
      ...overrides,
    } as unknown as SourceStatus;
    expect(sourceHealth(source)).toBe(expected);
  });
});
