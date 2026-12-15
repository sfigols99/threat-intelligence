import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { CatalogFilters, formToSearch } from "@/components/catalog/catalog-filters";
import { pageWindow, Pagination } from "@/components/catalog/pagination";
import { VulnerabilityTable } from "@/components/catalog/vulnerability-table";
import type { VulnerabilitySummary } from "@/lib/api-types";
import { parseCatalogParams } from "@/lib/catalog-params";

const router = { push: vi.fn() };
vi.mock("next/navigation", () => ({ useRouter: () => router }));

beforeEach(() => router.push.mockReset());

const NOW = new Date("2026-12-15T12:00:00Z");

export const SAMPLE: VulnerabilitySummary = {
  canonical_id: "CVE-2026-0001",
  cve_id: "CVE-2026-0001",
  title: null,
  description: "Remote code execution in Example Server.",
  published_at: "2026-12-14T08:00:00Z",
  last_modified_at: "2026-12-15T09:00:00Z",
  rejected: false,
  severity: {
    rating: "critical",
    score: 9.8,
    cvss_version: "3.1",
    vector: "CVSS:3.1/AV:N",
    assessor: "nvd@nist.gov",
    source: "nvd",
  },
  sources: ["nvd"],
  products: [{ vendor: "example", product: "example_server" }],
  products_total: 4,
  kev: null,
  epss: null,
  watchlist_match: false,
  first_seen_at: "2026-12-14T09:00:00Z",
  updated_at: "2026-12-15T09:00:00Z",
};

describe("VulnerabilityTable", () => {
  it("renders a dense, linked row with severity, products and dates", () => {
    render(<VulnerabilityTable items={[SAMPLE]} now={NOW} caption="Results" />);

    const row = screen.getByTestId("vulnerability-row");
    expect(within(row).getByRole("link", { name: "CVE-2026-0001" })).toHaveAttribute(
      "href",
      "/vulnerabilities/CVE-2026-0001",
    );
    expect(within(row).getByText("Critical")).toBeInTheDocument();
    expect(within(row).getByText("9.8")).toBeInTheDocument();
    expect(within(row).getByText("example · example server")).toBeInTheDocument();
    expect(within(row).getByText("+3 more")).toBeInTheDocument();
  });

  it("shows KEV listing and EPSS apart from severity", () => {
    render(
      <VulnerabilityTable
        items={[
          {
            ...SAMPLE,
            kev: {
              vulnerability_name: "Example RCE",
              date_added: "2026-12-14",
              due_date: "2027-01-04",
              known_ransomware_use: true,
            },
            epss: { probability: 0.9431, percentile: 0.999, score_date: "2026-12-15" },
          },
        ]}
        now={NOW}
        caption="Results"
      />,
    );
    const row = screen.getByTestId("vulnerability-row");
    expect(within(row).getAllByText("KEV").length).toBeGreaterThan(0);
    expect(within(row).getByText("94%")).toBeInTheDocument();
    expect(row.querySelector("[data-severity='critical']")).toBeInTheDocument();
  });

  it("shows unknown severity and missing text explicitly", () => {
    render(
      <VulnerabilityTable
        items={[
          { ...SAMPLE, severity: null, description: null, published_at: null, products: [] },
        ]}
        now={NOW}
        caption="Results"
      />,
    );
    const row = screen.getByTestId("vulnerability-row");
    expect(row.querySelector("[data-severity='unknown']")).toHaveTextContent("Unknown");
    expect(within(row).getByText("No description published")).toBeInTheDocument();
    expect(within(row).getAllByText("Unknown").length).toBeGreaterThanOrEqual(2);
  });
});

describe("CatalogFilters", () => {
  it("submits a clean URL without empty values or the page number", async () => {
    render(<CatalogFilters params={parseCatalogParams({ page: "3" })} sources={["nvd"]} />);
    const user = userEvent.setup();

    await user.type(
      screen.getByRole("searchbox", { name: /Search by CVE identifier/ }),
      "openssl{Enter}",
    );

    expect(router.push).toHaveBeenLastCalledWith("/vulnerabilities?q=openssl");
  });

  it("applies severity toggles immediately and keeps them keyboard accessible", async () => {
    render(<CatalogFilters params={parseCatalogParams({ q: "x" })} sources={[]} />);

    await userEvent.setup().click(screen.getByRole("checkbox", { name: "Critical" }));

    expect(router.push).toHaveBeenLastCalledWith("/vulnerabilities?q=x&severity=critical");
  });

  it("drops a custom range when a publication preset is chosen", () => {
    const form = document.createElement("form");
    form.innerHTML = `
      <input name="published" value="7d" />
      <input name="published_from" value="2026-01-01" />
      <input name="sort" value="-published_at" />
      <input name="page_size" value="25" />
      <input name="vendor" value="  " />`;
    expect(formToSearch(form)).toBe("?published=7d");
  });

  it("opens the advanced panel when an advanced filter is active", () => {
    render(<CatalogFilters params={parseCatalogParams({ vendor: "apache" })} sources={[]} />);
    expect(screen.getByText("More filters").closest("details")).toHaveAttribute("open");
    expect(screen.getByLabelText("CPE vendor")).toHaveValue("apache");
  });
});

describe("Pagination", () => {
  it.each([
    [1, 1, [1]],
    [1, 10, [1, 2, "gap", 10]],
    [5, 10, [1, "gap", 4, 5, 6, "gap", 10]],
    [10, 10, [1, "gap", 9, 10]],
  ])("pageWindow(%s, %s)", (current, last, expected) => {
    expect(pageWindow(current, last)).toEqual(expected);
  });

  it("summarizes the range and marks the current page", () => {
    render(
      <Pagination page={2} pageSize={25} total={60} lastPage={3} href={(p) => `/x?page=${p}`} />,
    );
    expect(screen.getByText("26–50 of 60 results")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Page 2" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Next page" })).toHaveAttribute("href", "/x?page=3");
  });
});
