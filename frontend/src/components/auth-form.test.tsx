import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AuthForm } from "@/components/auth-form";

const router = { replace: vi.fn(), refresh: vi.fn() };

vi.mock("next/navigation", () => ({ useRouter: () => router }));

function respondWith(...responses: Response[]) {
  const fetchMock = vi.spyOn(globalThis, "fetch");
  for (const response of responses) {
    fetchMock.mockResolvedValueOnce(response);
  }
  return fetchMock;
}

async function submit(email = "alice@example.com", password = "correct horse battery") {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText("Email"), email);
  await user.type(screen.getByLabelText("Password"), password);
  await user.click(screen.getByRole("button"));
}

beforeEach(() => {
  router.replace.mockReset();
  router.refresh.mockReset();
});

describe("AuthForm", () => {
  it("renders an accessible login form", () => {
    render(<AuthForm mode="login" />);

    expect(screen.getByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.getByLabelText("Email")).toHaveAttribute("autocomplete", "email");
    expect(screen.getByLabelText("Password")).toHaveAttribute("autocomplete", "current-password");
    expect(screen.getByRole("link", { name: "Create one" })).toHaveAttribute("href", "/register");
  });

  it("requires a 12-character password when registering", () => {
    render(<AuthForm mode="register" />);

    expect(screen.getByLabelText("Password")).toHaveAttribute("minlength", "12");
    expect(screen.getByLabelText("Password")).toHaveAttribute("autocomplete", "new-password");
  });

  it("signs in and navigates to the overview", async () => {
    const fetchMock = respondWith(Response.json({ id: "1", email: "alice@example.com" }));
    render(<AuthForm mode="login" />);

    await submit();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/v1/auth/login");
    expect(router.replace).toHaveBeenCalledWith("/");
    expect(router.refresh).toHaveBeenCalled();
  });

  it("registers, then signs in", async () => {
    const fetchMock = respondWith(
      Response.json({ id: "1" }, { status: 201 }),
      Response.json({ id: "1" }),
    );
    render(<AuthForm mode="register" />);

    await submit();

    expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
      "/api/v1/auth/register",
      "/api/v1/auth/login",
    ]);
    expect(router.replace).toHaveBeenCalledWith("/");
  });

  it("shows an error and stays on the page when credentials are rejected", async () => {
    respondWith(Response.json({ detail: "Invalid email or password" }, { status: 401 }));
    render(<AuthForm mode="login" />);

    await submit();

    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email or password.");
    expect(router.replace).not.toHaveBeenCalled();
    expect(screen.getByRole("button")).toBeEnabled();
  });

  it("reports an unreachable service", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("Failed to fetch"));
    render(<AuthForm mode="login" />);

    await submit();

    expect(await screen.findByRole("alert")).toHaveTextContent("could not be reached");
  });
});
