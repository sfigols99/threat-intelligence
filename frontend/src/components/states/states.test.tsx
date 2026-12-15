import { render, screen } from "@testing-library/react";
import { ShieldAlertIcon } from "lucide-react";
import { describe, expect, it } from "vitest";

import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { Notice } from "@/components/states/notice";
import { UnknownValue } from "@/components/states/unknown-value";

describe("state components", () => {
  it("renders an explicit empty state with guidance and an action", () => {
    render(
      <EmptyState
        icon={ShieldAlertIcon}
        title="No vulnerabilities match"
        description="Clear a filter to widen the search."
        action={<button type="button">Clear filters</button>}
      />,
    );
    expect(screen.getByTestId("empty-state")).toHaveTextContent("No vulnerabilities match");
    expect(screen.getByText("Clear a filter to widen the search.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Clear filters" })).toBeInTheDocument();
  });

  it("announces errors without exposing server details", () => {
    render(<ErrorState />);
    expect(screen.getByRole("alert")).toHaveTextContent("This section could not be loaded");
  });

  it("renders unknown values distinctly, with the reason for assistive technology", () => {
    render(<UnknownValue reason="No CVSS assessment published" />);
    const value = screen.getByText("Unknown");
    expect(value).toHaveAttribute("data-unknown", "true");
    expect(value).toHaveAttribute("title", "No CVSS assessment published");
    expect(value).toHaveTextContent("(No CVSS assessment published)");
  });

  it("marks warnings as status messages", () => {
    render(
      <Notice tone="warning" title="Data may be outdated">
        NVD last synchronized 3 d ago.
      </Notice>,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Data may be outdated");
  });
});
