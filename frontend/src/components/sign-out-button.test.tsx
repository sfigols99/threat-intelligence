import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { SignOutButton } from "@/components/sign-out-button";

const router = { replace: vi.fn(), refresh: vi.fn() };

vi.mock("next/navigation", () => ({ useRouter: () => router }));

beforeEach(() => {
  router.replace.mockReset();
  router.refresh.mockReset();
});

async function clickSignOut() {
  await userEvent.setup().click(screen.getByRole("button", { name: "Sign out" }));
}

describe("SignOutButton", () => {
  it("revokes the session and returns to sign in", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    render(<SignOutButton />);

    await clickSignOut();

    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/v1/auth/logout");
    expect(router.replace).toHaveBeenCalledWith("/login");
  });

  it("treats an already expired session as signed out", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      Response.json({ detail: "Not authenticated" }, { status: 401 }),
    );
    render(<SignOutButton />);

    await clickSignOut();

    expect(router.replace).toHaveBeenCalledWith("/login");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows an error and stays signed in when the service fails", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response(null, { status: 503 }));
    render(<SignOutButton />);

    await clickSignOut();

    expect(await screen.findByRole("alert")).toHaveTextContent("service is unavailable");
    expect(router.replace).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeEnabled();
  });
});
