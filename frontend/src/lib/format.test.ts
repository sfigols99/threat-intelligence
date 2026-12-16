import { describe, expect, it } from "vitest";

import {
  formatCount,
  formatDate,
  formatDateTime,
  formatDuration,
  formatInterval,
  formatPercentile,
  formatProbability,
  formatRelative,
  formatScore,
  pluralize,
} from "@/lib/format";

const NOW = new Date("2026-12-15T12:00:00Z");

describe("date formatting", () => {
  it.each([
    [null, null],
    [undefined, null],
    ["", null],
    ["not a date", null],
    ["2026-12-15T09:04:05.123+00:00", "2026-12-15 09:04 UTC"],
    ["2026-12-15T23:30:00-05:00", "2026-12-16 04:30 UTC"],
  ])("formatDateTime(%s) = %s", (value, expected) => {
    expect(formatDateTime(value)).toBe(expected);
  });

  it("formats dates in UTC", () => {
    expect(formatDate("2026-12-15T23:30:00-05:00")).toBe("2026-12-16");
    expect(formatDate(null)).toBeNull();
  });

  it.each([
    ["2026-12-15T11:59:40Z", "just now"],
    ["2026-12-15T11:55:00Z", "5 min ago"],
    ["2026-12-15T09:00:00Z", "3 h ago"],
    ["2026-12-13T12:00:00Z", "2 d ago"],
    ["2026-12-18T12:00:00Z", "in 3 d"],
    ["2026-01-01T00:00:00Z", "2026-01-01"],
    [null, null],
  ])("formatRelative(%s) = %s", (value, expected) => {
    expect(formatRelative(value, NOW)).toBe(expected);
  });
});

describe("number formatting", () => {
  it.each([
    [null, null],
    [-1, null],
    [850, "850 ms"],
    [12_400, "12.4 s"],
    [185_000, "3 min 05 s"],
  ])("formatDuration(%s) = %s", (value, expected) => {
    expect(formatDuration(value)).toBe(expected);
  });

  it.each([
    [7200, "2 h"],
    [86_400, "1 d"],
    [1800, "30 min"],
  ])("formatInterval(%s) = %s", (value, expected) => {
    expect(formatInterval(value)).toBe(expected);
  });

  it("keeps small EPSS probabilities visible and never rounds them to zero", () => {
    expect(formatProbability(0)).toBe("0%");
    expect(formatProbability(0.00043)).toBe("<0.1%");
    expect(formatProbability(0.0431)).toBe("4.3%");
    expect(formatProbability(0.9731)).toBe("97%");
  });

  it.each([
    [0.973, "97th"],
    [0.011, "1st"],
    [0.12, "12th"],
    [0.22, "22nd"],
    [0.03, "3rd"],
    [1, "100th"],
  ])("formatPercentile(%s) = %s", (value, expected) => {
    expect(formatPercentile(value)).toBe(expected);
  });

  it("formats scores and counts", () => {
    expect(formatScore(9)).toBe("9.0");
    expect(formatCount(12345)).toBe("12,345");
    expect(pluralize(1, "record")).toBe("1 record");
    expect(pluralize(2, "record")).toBe("2 records");
  });
});
