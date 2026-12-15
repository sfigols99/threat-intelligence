"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { apiDelete, describeApiError } from "@/lib/api";
import type { SessionInfo } from "@/lib/api-types";
import { formatDateTime } from "@/lib/format";

/** Active sign-in sessions of the current user, with revocation of the others. */
export function SessionList({ sessions }: { sessions: SessionInfo[] }) {
  const router = useRouter();
  const [pendingId, setPendingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function revoke(id: string) {
    setPendingId(id);
    setError(null);
    try {
      await apiDelete(`/api/v1/auth/sessions/${encodeURIComponent(id)}`);
      router.refresh();
    } catch (err) {
      setError(describeApiError(err));
    } finally {
      setPendingId(null);
    }
  }

  return (
    <div className="grid gap-2">
      {error ? (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      ) : null}
      <ul className="divide-y rounded-md border">
        {sessions.map((session) => (
          <li key={session.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
            <div className="grid gap-0.5 text-sm">
              <span className="flex items-center gap-2">
                Signed in {formatDateTime(session.created_at)}
                {session.current ? <Badge variant="success">This session</Badge> : null}
              </span>
              <span className="text-xs text-muted-foreground">
                Expires {formatDateTime(session.expires_at)}
              </span>
            </div>
            {session.current ? null : (
              <Button
                size="sm"
                variant="outline"
                disabled={pendingId !== null}
                onClick={() => revoke(session.id)}
                aria-label={`Revoke session signed in ${formatDateTime(session.created_at)}`}
              >
                {pendingId === session.id ? "Revoking…" : "Revoke"}
              </Button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
