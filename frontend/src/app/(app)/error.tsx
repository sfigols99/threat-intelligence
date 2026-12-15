"use client";

import { ErrorState } from "@/components/states/error-state";
import { Button } from "@/components/ui/button";

/** Last-resort boundary for a page that failed to render. Shows no error details. */
export default function AppError({ reset }: { error: Error; reset: () => void }) {
  return (
    <ErrorState
      title="This page could not be displayed"
      description="Something went wrong while loading this page. Try again; if the problem persists, check the API and worker logs."
      action={
        <Button size="sm" variant="outline" onClick={reset}>
          Try again
        </Button>
      }
    />
  );
}
