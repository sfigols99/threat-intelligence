import { describe, expect, it } from "vitest";

import { feedHref, parseFeedParams, toFeedApiQuery } from "@/lib/feed-params";

const NOW = new Date("2026-12-15T12:00:00Z");

describe("feed params", () => {
  it("parses valid values and drops invalid ones", () => {
    expect(
      parseFeedParams({
        q: " ransomware ",
        category: ["advisory", "rumor", "advisory"],
        source: "Bad Source",
        period: "7d",
        cve: "cve-2026-1234",
        watchlist: "true",
        page: "9999",
      }),
    ).toEqual({
      q: "ransomware",
      category: ["advisory"],
      source: undefined,
      period: "7d",
      cve: "CVE-2026-1234",
      watchlist: true,
      page: 1,
    });
  });

  it("maps to the API and back to short URLs", () => {
    const params = parseFeedParams({ period: "24h", source: "cisa_advisories", page: "2" });
    expect(toFeedApiQuery(params, NOW)).toMatchObject({
      published_from: "2026-12-14T12:00:00.000Z",
      source: ["cisa_advisories"],
      page: 2,
      page_size: 25,
    });
    expect(feedHref(params, { page: 1 })).toBe("/feed?source=cisa_advisories&period=24h");
    expect(feedHref(parseFeedParams({}))).toBe("/feed");
  });
});
