"use client";

import { BinocularsIcon, SearchIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useRef } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { FEED_CATEGORIES, FEED_PERIODS, type FeedParams } from "@/lib/feed-params";
import { cn } from "@/lib/utils";

const PERIOD_LABELS: Record<keyof typeof FEED_PERIODS, string> = {
  "24h": "Last 24 hours",
  "7d": "Last 7 days",
  "30d": "Last 30 days",
};

const chip =
  "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs transition-colors select-none hover:bg-accent has-[:checked]:border-primary/60 has-[:checked]:bg-primary/10 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-ring";

export function FeedFilters({
  params,
  sources,
}: {
  params: FeedParams;
  sources: { source: string; name: string }[];
}) {
  const router = useRouter();
  const formRef = useRef<HTMLFormElement>(null);

  function navigate(form: HTMLFormElement) {
    const query = new URLSearchParams();
    for (const [key, value] of new FormData(form).entries()) {
      const text = typeof value === "string" ? value.trim() : "";
      if (text) query.append(key, text);
    }
    const encoded = query.toString();
    router.push(`/feed${encoded ? `?${encoded}` : ""}`);
  }
  const submitNow = () => formRef.current && navigate(formRef.current);

  return (
    <form
      ref={formRef}
      role="search"
      aria-label="Filter the intelligence feed"
      action="/feed"
      method="get"
      onSubmit={(event) => {
        event.preventDefault();
        navigate(event.currentTarget);
      }}
      className="grid gap-3"
    >
      <div className="flex flex-col gap-2 md:flex-row md:items-center">
        <div className="relative min-w-0 flex-1">
          <SearchIcon
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            type="search"
            name="q"
            defaultValue={params.q ?? ""}
            maxLength={200}
            aria-label="Search titles and excerpts"
            placeholder="Search titles and excerpts"
            className="h-9 pl-8"
          />
        </div>
        <NativeSelect
          name="period"
          defaultValue={params.period ?? ""}
          onChange={submitNow}
          aria-label="Publication period"
          className="md:w-44"
        >
          <option value="">Any time</option>
          {Object.entries(PERIOD_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </NativeSelect>
        <NativeSelect
          name="source"
          defaultValue={params.source ?? ""}
          onChange={submitNow}
          aria-label="Source"
          className="md:w-60"
        >
          <option value="">All sources</option>
          {sources.map((source) => (
            <option key={source.source} value={source.source}>
              {source.name}
            </option>
          ))}
        </NativeSelect>
        {params.cve ? <input type="hidden" name="cve" value={params.cve} /> : null}
        <Button type="submit" size="sm" className="h-9">
          Search
        </Button>
      </div>
      <fieldset className="flex flex-wrap items-center gap-1.5">
        <legend className="sr-only">Categories and watchlist</legend>
        {Object.entries(FEED_CATEGORIES).map(([value, label]) => (
          <label key={value} className={chip}>
            <input
              type="checkbox"
              name="category"
              value={value}
              defaultChecked={params.category.includes(value as never)}
              onChange={submitNow}
              className="sr-only"
            />
            {label}
          </label>
        ))}
        <span aria-hidden="true" className="mx-1 h-5 w-px bg-border" />
        <label className={cn(chip)}>
          <input
            type="checkbox"
            name="watchlist"
            value="true"
            defaultChecked={params.watchlist}
            onChange={submitNow}
            className="sr-only"
          />
          <BinocularsIcon aria-hidden="true" className="size-3" />
          Relevant to my watchlist
        </label>
      </fieldset>
    </form>
  );
}
