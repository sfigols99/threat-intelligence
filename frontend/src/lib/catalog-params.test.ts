import { describe, expect, it } from "vitest";

import {
  activeFilters,
  catalogHref,
  lastPage,
  parseCatalogParams,
  toApiQuery,
} from "@/lib/catalog-params";

const NOW = new Date("2026-12-15T12:00:00Z");

describe("parseCatalogParams", () => {
  it("uses safe defaults", () => {
    expect(parseCatalogParams({})).toEqual({
      q: undefined,
      severity: [],
      published: undefined,
      published_from: undefined,
      published_to: undefined,
      modified_from: undefined,
      modified_to: undefined,
      cvss_min: undefined,
      cvss_max: undefined,
      source: undefined,
      vendor: undefined,
      product: undefined,
      sort: "-published_at",
      page: 1,
      page_size: 25,
    });
  });

  it("keeps valid values and drops invalid ones instead of sending them to the API", () => {
    const params = parseCatalogParams({
      q: "  remote code  ",
      severity: ["critical", "bogus", "unknown", "critical"],
      published: "7d",
      published_from: "2026-02-31x",
      modified_from: "2026-12-01",
      cvss_min: "7.0",
      cvss_max: "11",
      source: "NVD; drop",
      vendor: "Apache",
      product: "http server",
      sort: "DROP TABLE",
      page: "-3",
      page_size: "1000",
    });
    expect(params).toMatchObject({
      q: "remote code",
      severity: ["critical", "unknown"],
      published: "7d",
      published_from: undefined,
      modified_from: "2026-12-01",
      cvss_min: "7.0",
      cvss_max: undefined,
      source: undefined,
      vendor: "apache",
      product: undefined,
      sort: "-published_at",
      page: 1,
      page_size: 25,
    });
  });
});

describe("toApiQuery", () => {
  it("turns a preset into a rolling window and date-only bounds into whole UTC days", () => {
    expect(
      toApiQuery(parseCatalogParams({ published: "24h", modified_to: "2026-12-10" }), NOW),
    ).toMatchObject({
      published_from: "2026-12-14T12:00:00.000Z",
      published_to: undefined,
      modified_to: "2026-12-10T23:59:59Z",
    });
    expect(
      toApiQuery(
        parseCatalogParams({ published_from: "2026-12-01", published_to: "2026-12-02" }),
        NOW,
      ),
    ).toMatchObject({
      published_from: "2026-12-01T00:00:00Z",
      published_to: "2026-12-02T23:59:59Z",
    });
  });
});

describe("links", () => {
  it("omits defaults so shared links stay short", () => {
    expect(catalogHref(parseCatalogParams({}))).toBe("/vulnerabilities");
    expect(catalogHref(parseCatalogParams({ severity: ["high"] }), { page: 3 })).toBe(
      "/vulnerabilities?severity=high&page=3",
    );
  });

  it("builds removable chips that reset to the first page", () => {
    const params = parseCatalogParams({
      q: "openssl",
      severity: ["critical", "high"],
      vendor: "openssl",
      page: "4",
    });
    const chips = activeFilters(params);
    expect(chips.map((chip) => chip.label)).toEqual([
      "Search: openssl",
      "Severity: critical",
      "Severity: high",
      "Vendor: openssl",
    ]);
    expect(chips.find((chip) => chip.key === "severity-critical")?.href).toBe(
      "/vulnerabilities?q=openssl&severity=high&vendor=openssl",
    );
  });

  it("never offers pages the API refuses", () => {
    expect(lastPage(0, 25)).toBe(1);
    expect(lastPage(51, 25)).toBe(3);
    expect(lastPage(1_000_000, 100)).toBe(100);
  });
});
