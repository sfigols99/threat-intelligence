// Display formatting. Times are shown in UTC so that every user sees the timestamps the
// sources publish; relative times are computed against an explicit "now" for determinism.

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

function parse(value: string | null | undefined): Date | null {
  if (!value) {
    return null;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** "2026-12-15 14:03 UTC", or null when the value is missing or invalid. */
export function formatDateTime(value: string | null | undefined): string | null {
  const date = parse(value);
  return date ? `${date.toISOString().slice(0, 16).replace("T", " ")} UTC` : null;
}

/** "2026-12-15" (UTC), or null when the value is missing or invalid. */
export function formatDate(value: string | null | undefined): string | null {
  const date = parse(value);
  return date ? date.toISOString().slice(0, 10) : null;
}

/** "just now", "5 min ago", "3 h ago", "2 d ago", or "in 3 d" for future times. */
export function formatRelative(value: string | null | undefined, now: Date): string | null {
  const date = parse(value);
  if (!date) {
    return null;
  }
  const delta = now.getTime() - date.getTime();
  const future = delta < 0;
  const abs = Math.abs(delta);
  let text: string;
  if (abs < MINUTE) {
    return "just now";
  } else if (abs < HOUR) {
    text = `${Math.floor(abs / MINUTE)} min`;
  } else if (abs < DAY) {
    text = `${Math.floor(abs / HOUR)} h`;
  } else if (abs < 60 * DAY) {
    text = `${Math.floor(abs / DAY)} d`;
  } else {
    return formatDate(value);
  }
  return future ? `in ${text}` : `${text} ago`;
}

/** Human-readable duration from milliseconds: "850 ms", "12.4 s", "3 min 05 s". */
export function formatDuration(ms: number | null | undefined): string | null {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) {
    return null;
  }
  if (ms < 1000) {
    return `${Math.round(ms)} ms`;
  }
  if (ms < MINUTE) {
    return `${(ms / 1000).toFixed(1)} s`;
  }
  const minutes = Math.floor(ms / MINUTE);
  const seconds = Math.floor((ms % MINUTE) / 1000);
  return `${minutes} min ${String(seconds).padStart(2, "0")} s`;
}

/** Human-readable interval from seconds: "2 h", "1 d", "30 min". */
export function formatInterval(seconds: number): string {
  if (seconds % 86_400 === 0) {
    return `${seconds / 86_400} d`;
  }
  if (seconds % 3600 === 0) {
    return `${seconds / 3600} h`;
  }
  return `${Math.round(seconds / 60)} min`;
}

const integerFormat = new Intl.NumberFormat("en-US");

export function formatCount(value: number): string {
  return integerFormat.format(value);
}

/** EPSS probability (0–1) as a percentage with precision that keeps small values visible. */
export function formatProbability(value: number): string {
  const percent = value * 100;
  if (percent === 0) {
    return "0%";
  }
  if (percent < 0.1) {
    return "<0.1%";
  }
  return `${percent < 10 ? percent.toFixed(1) : percent.toFixed(0)}%`;
}

/** Percentile (0–1) as an ordinal rank: 0.973 → "97th". */
export function formatPercentile(value: number): string {
  const rank = Math.min(100, Math.max(0, Math.floor(value * 100)));
  const mod100 = rank % 100;
  const suffix =
    mod100 >= 11 && mod100 <= 13 ? "th" : ({ 1: "st", 2: "nd", 3: "rd" }[rank % 10] ?? "th");
  return `${rank}${suffix}`;
}

/** CVSS base score with one decimal place, as published. */
export function formatScore(value: number): string {
  return value.toFixed(1);
}

export function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return `${formatCount(count)} ${count === 1 ? singular : plural}`;
}
