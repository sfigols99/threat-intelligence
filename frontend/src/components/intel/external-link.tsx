import { ExternalLinkIcon } from "lucide-react";

import { cn } from "@/lib/utils";

/** Only absolute http(s) URLs are ever rendered as links (defense in depth: the API validates too). */
export function safeExternalUrl(url: string | null | undefined): string | null {
  if (!url) {
    return null;
  }
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/**
 * A link to original source content. Opens in a new tab without a referrer or opener;
 * this application never fetches the target itself.
 */
export function ExternalLink({
  href,
  children,
  className,
  showIcon = true,
}: {
  href: string | null | undefined;
  children?: React.ReactNode;
  className?: string;
  showIcon?: boolean;
}) {
  const safe = safeExternalUrl(href);
  if (!safe) {
    return <span className={cn("break-all text-muted-foreground", className)}>{children ?? href}</span>;
  }
  return (
    <a
      href={safe}
      target="_blank"
      rel="noopener noreferrer nofollow"
      referrerPolicy="no-referrer"
      className={cn(
        "inline-flex max-w-full items-baseline gap-1 break-all text-primary underline-offset-4 hover:underline",
        className,
      )}
    >
      <span className="min-w-0">{children ?? safe}</span>
      {showIcon ? <ExternalLinkIcon aria-hidden="true" className="size-3 shrink-0 self-center" /> : null}
      <span className="sr-only"> (opens the original source in a new tab)</span>
    </a>
  );
}
