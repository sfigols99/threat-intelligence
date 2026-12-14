import "server-only";

import { cookies } from "next/headers";

import type { SystemStatus, User } from "@/lib/api-types";

export const SESSION_COOKIE_NAME = "ti_session";

const REQUEST_TIMEOUT_MS = 5000;

function apiBaseUrl(): string {
  return (process.env.API_INTERNAL_URL ?? "http://localhost:8000").replace(/\/+$/, "");
}

export type ApiResult<T> =
  | { kind: "ok"; data: T }
  | { kind: "unauthenticated" }
  | { kind: "error"; status: number | null };

/** Call the API from a server component, forwarding only the session cookie. */
async function serverGet<T>(path: string): Promise<ApiResult<T>> {
  const session = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  if (!session) {
    return { kind: "unauthenticated" };
  }
  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl()}${path}`, {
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
  if (!response.ok) {
    return { kind: "error", status: response.status };
  }
  return { kind: "ok", data: (await response.json()) as T };
}

export function getCurrentUser(): Promise<ApiResult<User>> {
  return serverGet<User>("/api/v1/auth/me");
}

export function getSystemStatus(): Promise<ApiResult<SystemStatus>> {
  return serverGet<SystemStatus>("/api/v1/system/status");
}
