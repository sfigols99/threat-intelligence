import { describe, expect, it, vi } from "vitest";

import { ApiError, apiPost, describeApiError } from "@/lib/api";

function mockFetch(response: Response) {
  return vi.spyOn(globalThis, "fetch").mockResolvedValue(response);
}

describe("apiPost", () => {
  it("sends JSON to the same origin and returns the parsed body", async () => {
    const fetchMock = mockFetch(Response.json({ id: "1" }, { status: 200 }));

    const result = await apiPost<{ id: string }>("/api/v1/auth/login", { email: "a@b.c" });

    expect(result).toEqual({ id: "1" });
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.c" }),
    });
  });

  it("returns null for 204 responses and sends no body when none is given", async () => {
    const fetchMock = mockFetch(new Response(null, { status: 204 }));

    await expect(apiPost("/api/v1/auth/logout")).resolves.toBeNull();
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({ headers: undefined, body: undefined });
  });

  it("throws ApiError with the server detail", async () => {
    mockFetch(Response.json({ detail: "Invalid email or password" }, { status: 401 }));

    const error = await apiPost("/api/v1/auth/login", {}).catch((e: unknown) => e);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 401, detail: "Invalid email or password" });
  });

  it("tolerates non-JSON error bodies", async () => {
    mockFetch(new Response("<html>Bad gateway</html>", { status: 502 }));

    await expect(apiPost("/api/v1/auth/login", {})).rejects.toMatchObject({
      status: 502,
      detail: null,
    });
  });
});

describe("describeApiError", () => {
  it.each([
    [new ApiError(401, "Invalid email or password"), "Invalid email or password."],
    [new ApiError(409, "Email already registered"), "An account with this email already exists."],
    [new ApiError(403, "Registration is disabled"), "Registration is disabled on this instance."],
    [new ApiError(403, "Cross-origin request rejected"), "The request was rejected."],
    [new ApiError(503, null), "The service is unavailable. Try again in a moment."],
    [new ApiError(418, null), "Something went wrong. Try again."],
    [new TypeError("Failed to fetch"), "The service could not be reached. Try again in a moment."],
  ])("maps %o to a user-facing message", (error, message) => {
    expect(describeApiError(error)).toBe(message);
  });

  it.each([
    [[{ loc: ["body", "email"], msg: "value is not a valid email address" }], "Enter a valid"],
    [[{ loc: ["body", "password"], msg: "String should have at least 12" }], "Passwords must"],
    [[{ loc: ["body", "other"] }], "The request was not valid"],
    ["unexpected", "The request was not valid"],
  ])("summarizes validation errors without echoing server text", (detail, prefix) => {
    expect(describeApiError(new ApiError(422, detail))).toMatch(new RegExp(`^${prefix}`));
  });
});
