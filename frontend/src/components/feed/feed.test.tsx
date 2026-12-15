import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { FeedFilters } from "@/components/feed/feed-filters";
import { FeedAttributions, FeedItemCard } from "@/components/feed/feed-item";
import type { FeedItem } from "@/lib/api-types";
import { parseFeedParams } from "@/lib/feed-params";

const router = { push: vi.fn() };
vi.mock("next/navigation", () => ({ useRouter: () => router }));
beforeEach(() => router.push.mockReset());

const NOW = new Date("2026-12-15T12:00:00Z");

const ITEM: FeedItem = {
  id: "1",
  title: "AA26-349A: Exploitation of <Widget> Server",
  url: "https://advisories.example.gov/aa26-349a",
  summary: "Threat actors exploit a SQL injection vulnerability.",
  category: "advisory",
  published_at: "2026-12-15T09:00:00Z",
  first_seen_at: "2026-12-15T09:30:00Z",
  source: "cisa_advisories",
  source_name: "CISA cybersecurity advisories",
  attribution: "Advisories from CISA (cisa.gov), a US federal government work.",
  cve_ids: ["CVE-2026-0001"],
  also_reported_by: [
    {
      source: "nodejs_security",
      source_name: "Node.js vulnerability reports",
      url: "https://vendor.example/post",
      published_at: null,
      attribution: null,
    },
  ],
  watchlist_relevance: "identifier",
};

describe("FeedItemCard", () => {
  it("renders an attributed, escaped story linking to the original", () => {
    render(<FeedItemCard item={ITEM} now={NOW} showAttribution />);
    const card = screen.getByTestId("feed-item");

    const link = within(card).getByRole("link", { name: /Exploitation of <Widget> Server/ });
    expect(link).toHaveAttribute("href", ITEM.url);
    expect(link).toHaveAttribute("rel", "noopener noreferrer nofollow");
    expect(within(card).getByText("Advisories")).toBeInTheDocument();
    expect(within(card).getByText("Watchlist: CVE match")).toBeInTheDocument();
    expect(within(card).getByRole("link", { name: "CVE-2026-0001" })).toHaveAttribute(
      "href",
      "/vulnerabilities/CVE-2026-0001",
    );
    expect(within(card).getByText(/Also reported by/)).toHaveTextContent(
      "Node.js vulnerability reports",
    );
    expect(within(card).getByText(/US federal government work/)).toBeInTheDocument();
    expect(card.querySelector("widget")).toBeNull();
  });

  it("says when only metadata is stored and when the date is unknown", () => {
    render(
      <FeedItemCard
        item={{ ...ITEM, summary: null, published_at: null, watchlist_relevance: "text" }}
        now={NOW}
        showAttribution
      />,
    );
    expect(screen.getByText(/Title and link only/)).toBeInTheDocument();
    expect(screen.getByText(/first seen/)).toBeInTheDocument();
    expect(screen.getByText("Watchlist: mention")).toBeInTheDocument();
  });
});

describe("FeedAttributions", () => {
  it("lists each source's attribution once", () => {
    render(<FeedAttributions items={[ITEM, { ...ITEM, id: "2" }]} />);
    expect(screen.getAllByText(/US federal government work/)).toHaveLength(1);
    expect(screen.getByText(/Node.js vulnerability reports:/).parentElement).toHaveTextContent(
      "Titles and links only",
    );
  });
});

describe("FeedFilters", () => {
  it("applies category and watchlist toggles through the URL", async () => {
    render(<FeedFilters params={parseFeedParams({})} sources={[]} />);
    const user = userEvent.setup();

    await user.click(screen.getByRole("checkbox", { name: "Advisories" }));
    expect(router.push).toHaveBeenLastCalledWith("/feed?category=advisory");

    await user.click(screen.getByRole("checkbox", { name: "Relevant to my watchlist" }));
    expect(router.push).toHaveBeenLastCalledWith("/feed?category=advisory&watchlist=true");
  });
});
