import { cn } from "@/lib/utils";

/** Product mark: concentric arcs of a radar sweep. Decorative; the name is always shown or labelled. */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className={cn("size-6 text-primary", className)}
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
    >
      <circle cx="12" cy="12" r="9.5" strokeOpacity="0.35" />
      <circle cx="12" cy="12" r="5.5" strokeOpacity="0.6" />
      <path d="M12 12 L19 5.5" />
      <circle cx="12" cy="12" r="1.6" fill="currentColor" stroke="none" />
    </svg>
  );
}
