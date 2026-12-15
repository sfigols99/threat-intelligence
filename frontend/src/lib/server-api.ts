import "server-only";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";

import type {
  Dashboard,
  DashboardRange,
  FeedPage,
  SessionInfo,
  SourceDetail,
  SourceStatus,
  SystemStatus,
  User,
  VulnerabilityDetail,
  VulnerabilityPage,
  Watchlist,
} from "@/lib/api-types";
import { buildQuery, type Query } from "@/lib/query";

export const SESSION_COOKIE_NAME = "ti_session";

const REQUEST_TIMEOUT_MS = 10_000;

function apiBaseUrl(): string {
  return (process.env.API_INTERNAL_URL ?? "http://localhost:8000").replace(/\/+$/, "");
}

export type ApiResult<T> =
  | { kind: "ok"; data: T }
  | { kind: "unauthenticated" }
  | { kind: "not_found" }
  | { kind: "error"; status: number | null };

/** Call the API from a server component, forwarding only the session cookie. */
export async function serverGet<T>(path: string, query?: Query): Promise<ApiResult<T>> {
  const session = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  if (!session) {
    return { kind: "unauthenticated" };
  }
  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl()}${path}${buildQuery(query)}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${session}`, accept: "application/json" },
      cache: "no-store",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    return { kind: "error", status: null };
  }
  if (response.status === 401) {
    return { kind: "unauthenticated" };
  }
  if (response.status === 404) {
    return { kind: "not_found" };
  }
  if (!response.ok) {
    return { kind: "error", status: response.status };
  }
  try {
    return { kind: "ok", data: (await response.json()) as T };
  } catch {
    return { kind: "error", status: response.status };
  }
}

/**
 * Resolve a result for a page: an expired session goes to sign-in; other outcomes are
 * returned for the page to render (data, not found or an explicit error state).
 */
export function requireSession<T>(
  result: ApiResult<T>,
): Exclude<ApiResult<T>, { kind: "unauthenticated" }> {
  if (result.kind === "unauthenticated") {
    redirect("/login");
  }
  return result;
}

export function getCurrentUser(): Promise<ApiResult<User>> {
  return serverGet<User>("/api/v1/auth/me");
}

export function getSystemStatus(): Promise<ApiResult<SystemStatus>> {
  return serverGet<SystemStatus>("/api/v1/system/status");
}

export function getSessions(): Promise<ApiResult<SessionInfo[]>> {
  return serverGet<SessionInfo[]>("/api/v1/auth/sessions");
}

export function getVulnerabilities(query: Query): Promise<ApiResult<VulnerabilityPage>> {
  return serverGet<VulnerabilityPage>("/api/v1/vulnerabilities", query);
}

export function getVulnerability(identifier: string): Promise<ApiResult<VulnerabilityDetail>> {
  return serverGet<VulnerabilityDetail>(`/api/v1/vulnerabilities/${encodeURIComponent(identifier)}`);
}

export function getSources(): Promise<ApiResult<SourceStatus[]>> {
  return serverGet<SourceStatus[]>("/api/v1/intelligence/sources");
}

export function getSource(source: string): Promise<ApiResult<SourceDetail>> {
  return serverGet<SourceDetail>(`/api/v1/intelligence/sources/${encodeURIComponent(source)}`);
}

export function getWatchlist(): Promise<ApiResult<Watchlist>> {
  return serverGet<Watchlist>("/api/v1/watchlist");
}

export function getFeed(query: Query): Promise<ApiResult<FeedPage>> {
  return serverGet<FeedPage>("/api/v1/feed", query);
}

export function getDashboard(range: DashboardRange): Promise<ApiResult<Dashboard>> {
  return serverGet<Dashboard>("/api/v1/dashboard", { range });
}
