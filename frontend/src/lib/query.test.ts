import { describe, expect, it } from "vitest";

import { buildQuery } from "@/lib/query";

describe("buildQuery", () => {
  it("skips empty values, repeats arrays and encodes values", () => {
    expect(
      buildQuery({
        q: "remote code",
        severity: ["critical", "high"],
        page: 2,
        kev: true,
        empty: "",
        missing: undefined,
        none: null,
      }),
    ).toBe("?q=remote+code&severity=critical&severity=high&page=2&kev=true");
  });

  it("returns an empty string when nothing remains", () => {
    expect(buildQuery(undefined)).toBe("");
    expect(buildQuery({ q: "" })).toBe("");
  });
});
