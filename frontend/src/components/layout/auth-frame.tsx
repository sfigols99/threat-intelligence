import { BrandMark } from "@/components/layout/brand-mark";

/** Centered frame for the sign-in and registration pages. */
export function AuthFrame({ children }: { children: React.ReactNode }) {
  return (
    <main className="flex min-h-dvh flex-col items-center justify-center gap-6 px-4 py-10">
      <div className="flex items-center gap-2.5">
        <BrandMark className="size-7" />
        <div className="grid">
          <span className="text-base font-semibold tracking-tight">Threat Intelligence</span>
          <span className="text-xs text-muted-foreground">
            Daily vulnerability and threat radar
          </span>
        </div>
      </div>
      {children}
    </main>
  );
}
