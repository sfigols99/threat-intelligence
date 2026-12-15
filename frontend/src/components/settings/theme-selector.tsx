"use client";

import { useState } from "react";

import { applyTheme } from "@/components/layout/theme-toggle";
import type { Theme } from "@/lib/preferences";
import { cn } from "@/lib/utils";

const OPTIONS: { value: Theme; label: string; description: string }[] = [
  { value: "dark", label: "Dark", description: "Default. Low glare for long sessions." },
  { value: "light", label: "Light", description: "Higher ambient-light readability." },
];

export function ThemeSelector({ initialTheme }: { initialTheme: Theme }) {
  const [theme, setTheme] = useState<Theme>(initialTheme);

  function choose(value: Theme) {
    applyTheme(value);
    setTheme(value);
  }

  return (
    <fieldset className="grid gap-2">
      <legend className="sr-only">Theme</legend>
      <div className="grid gap-2 sm:grid-cols-2">
        {OPTIONS.map((option) => (
          <label
            key={option.value}
            className={cn(
              "flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm transition-colors hover:bg-accent/50",
              theme === option.value && "border-primary/60 bg-primary/5",
            )}
          >
            <input
              type="radio"
              name="theme"
              value={option.value}
              checked={theme === option.value}
              onChange={() => choose(option.value)}
              className="mt-0.5 accent-[var(--primary)]"
            />
            <span className="grid gap-0.5">
              <span className="font-medium">{option.label}</span>
              <span className="text-xs text-muted-foreground">{option.description}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}
