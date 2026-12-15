import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AddTechnology } from "@/components/watchlist/add-technology";
import { WatchlistEntries } from "@/components/watchlist/entry-list";
import { targetCatalogHref, targetLabel } from "@/components/watchlist/labels";
import { WatchlistMatches } from "@/components/watchlist/watchlist-matches";
import type { WatchlistEntry } from "@/lib/api-types";

const router = { refresh: vi.fn() };
vi.mock("next/navigation", () => ({ useRouter: () => router }));

beforeEach(() => router.refresh.mockReset());

const ENTRY: WatchlistEntry = {
  id: "11111111-1111-4111-8111-111111111111",
  kind: "product",
  vendor: "apache",
  product: "http_server",
  ecosystem: null,
  keyword: null,
  match_type: "identifier",
  created_at: "2026-12-15T10:00:00Z",
  matching_vulnerabilities: 12,
  new_last_7_days: 3,
};

describe("labels", () => {
  it("renders CPE names readably and links to the matching catalog view", () => {
    expect(targetLabel(ENTRY)).toBe("apache · http server");
    expect(targetCatalogHref(ENTRY)).toBe("/vulnerabilities?vendor=apache&product=http_server");
    expect(targetLabel({ ...ENTRY, kind: "keyword", keyword: "log4j" })).toBe("“log4j”");
    expect(targetCatalogHref({ ...ENTRY, kind: "keyword", keyword: "log4j" })).toBe(
      "/vulnerabilities?q=log4j",
    );
  });
});

describe("AddTechnology", () => {
  it("suggests catalog technologies and follows the chosen one", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        Response.json([
          {
            kind: "product",
            vendor: "apache",
            product: "http_server",
            ecosystem: null,
            keyword: null,
            vulnerability_count: 42,
          },
        ]),
      )
      .mockResolvedValueOnce(Response.json(ENTRY, { status: 201 }));
    render(<AddTechnology />);
    const user = userEvent.setup();

    await user.type(screen.getByLabelText("Search product names"), "http serv");
    const suggestion = await screen.findByRole("button", { name: /apache · http server/ });
    expect(suggestion).toHaveTextContent("42 vulnerabilities");
    await user.click(suggestion);

    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/v1/technologies?q=http+serv&kind=product&limit=8");
    const [path, init] = fetchMock.mock.calls[1] ?? [];
    expect(path).toBe("/api/v1/watchlist");
    expect(JSON.parse(String(init?.body))).toEqual({
      kind: "product",
      vendor: "apache",
      product: "http_server",
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Now following apache · http server.");
    expect(router.refresh).toHaveBeenCalled();
  });

  it("follows a keyword and explains duplicates", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      Response.json({ detail: "Already in your watchlist" }, { status: 409 }),
    );
    render(<AddTechnology />);
    const user = userEvent.setup();

    await user.click(screen.getByRole("radio", { name: "Keyword" }));
    await user.type(screen.getByLabelText("Keyword to follow"), "log4j");
    await user.click(screen.getByRole("button", { name: "Follow" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("You already follow this technology.");
    expect(router.refresh).not.toHaveBeenCalled();
  });

  it("reports when nothing in the catalog matches", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(Response.json([]));
    render(<AddTechnology />);

    await userEvent.setup().type(screen.getByLabelText("Search product names"), "zz");

    expect(await screen.findByText(/No product in the catalog matches/)).toBeInTheDocument();
  });
});

describe("WatchlistEntries", () => {
  it("lists entries with their match type and counts, and removes one", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    render(
      <WatchlistEntries
        entries={[
          ENTRY,
          {
            ...ENTRY,
            id: "22222222-2222-4222-8222-222222222222",
            kind: "keyword",
            vendor: null,
            product: null,
            keyword: "log4j",
            match_type: "text",
            new_last_7_days: 0,
          },
        ]}
      />,
    );
    const [product, keyword] = screen.getAllByTestId("watchlist-entry");
    expect(within(product as HTMLElement).getByText("Identifier (CPE)")).toBeInTheDocument();
    expect(within(keyword as HTMLElement).getByText("Potential (text)")).toBeInTheDocument();
    expect(within(product as HTMLElement).getByRole("link", { name: "12" })).toHaveAttribute(
      "href",
      "/vulnerabilities?vendor=apache&product=http_server",
    );

    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: "Stop following apache · http server" }));

    expect(fetchMock.mock.calls[0]?.[0]).toBe(`/api/v1/watchlist/${ENTRY.id}`);
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({ method: "DELETE" });
    expect(router.refresh).toHaveBeenCalled();
  });
});

describe("WatchlistMatches", () => {
  it("shows evidence and never claims confirmed exposure", () => {
    render(
      <WatchlistMatches
        matches={[
          {
            entry_id: ENTRY.id,
            kind: "product",
            vendor: "apache",
            product: "http_server",
            ecosystem: null,
            keyword: null,
            match_type: "identifier",
            evidence: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
          },
          {
            entry_id: "x",
            kind: "keyword",
            vendor: null,
            product: null,
            ecosystem: null,
            keyword: "smuggling",
            match_type: "text",
            evidence: "smuggling",
          },
        ]}
      />,
    );
    expect(screen.getByText("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")).toBeInTheDocument();
    expect(screen.getByText(/verify that it concerns/)).toBeInTheDocument();
    expect(screen.queryByText(/exposed/i)).not.toBeInTheDocument();
  });

  it("explains an empty result", () => {
    render(<WatchlistMatches matches={[]} />);
    expect(screen.getByRole("link", { name: "Manage your watchlist" })).toHaveAttribute(
      "href",
      "/watchlist",
    );
  });
});
