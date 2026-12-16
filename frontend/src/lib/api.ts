// Browser-side API access. Requests go to the same origin and are proxied to the backend.

export class ApiError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(status: number, detail: unknown) {
    super(`API request failed with status ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

async function apiRequest<T>(method: string, path: string, body?: unknown): Promise<T | null> {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    let detail: unknown = null;
    try {
      detail = ((await response.json()) as { detail?: unknown }).detail ?? null;
    } catch {
      // Non-JSON error bodies (e.g. a proxy error page) carry no usable detail.
    }
    throw new ApiError(response.status, detail);
  }
  if (response.status === 204) {
    return null;
  }
  return (await response.json()) as T;
}

export async function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: { accept: "application/json" },
    signal,
  });
  if (!response.ok) {
    throw new ApiError(response.status, null);
  }
  return (await response.json()) as T;
}

export function apiPost<T>(path: string, body?: unknown): Promise<T | null> {
  return apiRequest<T>("POST", path, body);
}

export function apiDelete(path: string): Promise<null> {
  return apiRequest<null>("DELETE", path);
}

type ValidationIssue = { loc?: unknown[]; msg?: string; type?: string };

function describeValidationError(detail: unknown): string {
  const issues = Array.isArray(detail) ? (detail as ValidationIssue[]) : [];
  const fields = new Set(issues.map((issue) => issue.loc?.at(-1)));
  if (fields.has("email")) {
    return "Enter a valid email address.";
  }
  if (fields.has("password")) {
    return "Passwords must be between 12 and 128 characters.";
  }
  return "The request was not valid. Check the form and try again.";
}

/** Map an API failure to a user-facing message without echoing server internals. */
export function describeApiError(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return "The service could not be reached. Try again in a moment.";
  }
  switch (error.status) {
    case 401:
      return "Invalid email or password.";
    case 403:
      return error.detail === "Registration is disabled"
        ? "Registration is disabled on this instance."
        : "The request was rejected.";
    case 409:
      return "An account with this email already exists.";
    case 422:
      return describeValidationError(error.detail);
    default:
      return error.status >= 500
        ? "The service is unavailable. Try again in a moment."
        : "Something went wrong. Try again.";
  }
}
