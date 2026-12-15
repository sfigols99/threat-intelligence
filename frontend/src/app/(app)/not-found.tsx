import Link from "next/link";

import { EmptyState } from "@/components/states/empty-state";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <EmptyState
      title="Page not found"
      description="The page or record you requested does not exist."
      action={
        <Button asChild size="sm" variant="outline">
          <Link href="/">Go to the overview</Link>
        </Button>
      }
    />
  );
}
