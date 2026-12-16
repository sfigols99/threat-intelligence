"use client";

import { LogOutIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import { ApiError, apiPost, describeApiError } from "@/lib/api";

export function SignOutButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function signOut() {
    setPending(true);
    setError(null);
    try {
      await apiPost("/api/v1/auth/logout");
    } catch (err) {
      // 401: the session already expired or was revoked, so the user is signed out.
      if (!(err instanceof ApiError && err.status === 401)) {
        setError(describeApiError(err));
        setPending(false);
        return;
      }
    }
    router.replace("/login");
    router.refresh();
  }

  return (
    <div className="flex items-center gap-3">
      {error ? (
        <p role="alert" className="max-w-48 text-xs text-destructive">
          {error}
        </p>
      ) : null}
      <Button variant="ghost" size="sm" onClick={signOut} disabled={pending}>
        <LogOutIcon aria-hidden="true" className="size-4" />
        <span>{pending ? "Signing out…" : "Sign out"}</span>
      </Button>
    </div>
  );
}
