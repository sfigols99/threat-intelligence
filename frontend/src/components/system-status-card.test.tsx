import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { formatTimestamp, SystemStatusCard } from "@/components/system-status-card";
import type { SystemStatus } from "@/lib/api-types";

const HEALTHY: SystemStatus = {
  version: "0.1.0",
  environment: "development",
  checks: { database: "ok", redis: "ok" },
  worker: { status: "ok", last_heartbeat_at: "2026-12-14T10:00:00.123456+00:00" },
};

function row(name: string) {
  const term = screen.getByText(name);
  return within(term.parentElement as HTMLElement);
}

describe("SystemStatusCard", () => {
  it("shows each dependency status and the last heartbeat", () => {
    render(<SystemStatusCard status={HEALTHY} />);

    expect(row("Database").getByText("Operational")).toBeInTheDocument();
    expect(row("Job queue (Redis)").getByText("Operational")).toBeInTheDocument();
    expect(row("Background worker").getByText("Operational")).toBeInTheDocument();
    expect(screen.getByText(/Last worker heartbeat: 2026-12-14 10:00:00 UTC/)).toBeInTheDocument();
    expect(screen.getByText("Version 0.1.0 · development")).toBeInTheDocument();
  });

  it("never presents an unknown worker as healthy", () => {
    render(
      <SystemStatusCard
        status={{ ...HEALTHY, worker: { status: "unknown", last_heartbeat_at: null } }}
      />,
    );

    expect(row("Background worker").getByText("Unknown")).toBeInTheDocument();
    expect(screen.getByText("Last worker heartbeat: never")).toBeInTheDocument();
  });

  it("shows degraded dependencies", () => {
    render(
      <SystemStatusCard
        status={{
          ...HEALTHY,
          checks: { database: "pending_migrations", redis: "unavailable" },
          worker: { status: "stale", last_heartbeat_at: HEALTHY.worker.last_heartbeat_at },
        }}
      />,
    );

    expect(row("Database").getByText("Migrations pending")).toBeInTheDocument();
    expect(row("Job queue (Redis)").getByText("Unavailable")).toBeInTheDocument();
    expect(row("Background worker").getByText("Stale")).toBeInTheDocument();
  });

  it("shows an explicit error state when status is missing", () => {
    render(<SystemStatusCard status={null} />);

    expect(screen.getByRole("alert")).toHaveTextContent("The API did not return a status.");
  });
});

describe("formatTimestamp", () => {
  it.each([
    [null, "never"],
    ["not a date", "unknown"],
    ["2026-01-02T03:04:05Z", "2026-01-02 03:04:05 UTC"],
  ])("formats %s", (value, expected) => {
    expect(formatTimestamp(value)).toBe(expected);
  });
});
