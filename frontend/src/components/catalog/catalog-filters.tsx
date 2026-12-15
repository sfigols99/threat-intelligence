"use client";

import { BinocularsIcon, SearchIcon, SlidersHorizontalIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useRef } from "react";

import { SEVERITY_LABELS, SEVERITY_SWATCH } from "@/components/intel/severity";
import { sourceLabel } from "@/components/intel/sources";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import {
  EPSS_THRESHOLDS,
  KEV_FILTERS,
  PAGE_SIZES,
  PUBLISHED_PRESETS,
  SEVERITY_FILTERS,
  SORT_OPTIONS,
  type CatalogParams,
} from "@/lib/catalog-params";
import { cn } from "@/lib/utils";

const PRESET_LABELS: Record<keyof typeof PUBLISHED_PRESETS, string> = {
  "24h": "Published: last 24 hours",
  "7d": "Published: last 7 days",
  "30d": "Published: last 30 days",
  "90d": "Published: last 90 days",
};

const ADVANCED_KEYS = [
  "published_from",
  "published_to",
  "modified_from",
  "modified_to",
  "cvss_min",
  "cvss_max",
  "source",
  "vendor",
  "product",
  "epss_min",
] as const;

/** Serialize the form into a clean URL: no empty values, and a new search starts at page 1. */
export function formToSearch(form: HTMLFormElement): string {
  const params = new URLSearchParams();
  const data = new FormData(form);
  for (const [key, value] of data.entries()) {
    const text = typeof value === "string" ? value.trim() : "";
    if (text && key !== "page") {
      params.append(key, text);
    }
  }
  // A preset publication window replaces a custom range.
  if (params.has("published")) {
    params.delete("published_from");
    params.delete("published_to");
  }
  if (params.get("sort") === "-published_at") params.delete("sort");
  if (params.get("page_size") === "25") params.delete("page_size");
  const query = params.toString();
  return query ? `?${query}` : "";
}

function Field({
  label,
  htmlFor,
  children,
  hint,
}: {
  label: string;
  htmlFor: string;
  children: React.ReactNode;
  hint?: string;
}) {
  return (
    <div className="grid gap-1">
      <label htmlFor={htmlFor} className="text-xs font-medium text-muted-foreground">
        {label}
      </label>
      {children}
      {hint ? <p className="text-[11px] text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

export function CatalogFilters({
  params,
  sources,
}: {
  params: CatalogParams;
  sources: string[];
}) {
  const router = useRouter();
  const formRef = useRef<HTMLFormElement>(null);

  function navigate(form: HTMLFormElement) {
    router.push(`/vulnerabilities${formToSearch(form)}`);
  }

  function submitNow() {
    if (formRef.current) navigate(formRef.current);
  }

  const advancedCount = ADVANCED_KEYS.filter((key) => Boolean(params[key])).length;
  const inputClass = "h-8 text-sm";

  return (
    <form
      ref={formRef}
      role="search"
      aria-label="Filter vulnerabilities"
      action="/vulnerabilities"
      method="get"
      onSubmit={(event) => {
        event.preventDefault();
        navigate(event.currentTarget);
      }}
      className="grid gap-3"
    >
      <div className="flex flex-col gap-2 lg:flex-row lg:items-center">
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
            aria-label="Search by CVE identifier, description, vendor or product"
            placeholder="CVE-2026-1234, a prefix, or words such as “apache http server”"
            className="h-9 pl-8"
          />
        </div>
        <NativeSelect
          name="published"
          defaultValue={params.published ?? ""}
          aria-label="Publication window"
          onChange={submitNow}
          className="lg:w-56"
        >
          <option value="">Published: any time</option>
          {Object.entries(PRESET_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </NativeSelect>
        <NativeSelect
          name="kev"
          defaultValue={params.kev ?? ""}
          aria-label="CISA KEV listing"
          onChange={submitNow}
          className="lg:w-60"
        >
          <option value="">Exploitation: any</option>
          {Object.entries(KEV_FILTERS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </NativeSelect>
        <Button type="submit" size="sm" className="h-9">
          Search
        </Button>
      </div>

      <fieldset className="flex flex-wrap items-center gap-1.5">
        <legend className="sr-only">Severity and watchlist</legend>
        <span aria-hidden="true" className="mr-1 text-xs text-muted-foreground">
          Severity
        </span>
        {SEVERITY_FILTERS.map((value) => (
          <label
            key={value}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs transition-colors select-none hover:bg-accent",
              "has-[:checked]:border-primary/60 has-[:checked]:bg-primary/10 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-ring",
            )}
          >
            <input
              type="checkbox"
              name="severity"
              value={value}
              defaultChecked={params.severity.includes(value)}
              onChange={submitNow}
              className="sr-only"
            />
            <span
              aria-hidden="true"
              className={cn("size-2 rounded-[2px]", SEVERITY_SWATCH[value])}
            />
            {SEVERITY_LABELS[value]}
          </label>
        ))}
        <span aria-hidden="true" className="mx-1 h-5 w-px bg-border" />
        <label
          className={cn(
            "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 text-xs transition-colors select-none hover:bg-accent",
            "has-[:checked]:border-primary/60 has-[:checked]:bg-primary/10 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-ring",
          )}
        >
          <input
            type="checkbox"
            name="watchlist"
            value="true"
            defaultChecked={params.watchlist}
            onChange={submitNow}
            className="sr-only"
          />
          <BinocularsIcon aria-hidden="true" className="size-3" />
          Matches my watchlist
        </label>
      </fieldset>

      <details
        className="group rounded-lg border bg-card/50 open:bg-card"
        open={advancedCount > 0 || undefined}
      >
        <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-2 text-sm font-medium select-none [&::-webkit-details-marker]:hidden">
          <SlidersHorizontalIcon aria-hidden="true" className="size-4 text-muted-foreground" />
          More filters
          {advancedCount > 0 ? (
            <span className="rounded bg-primary/15 px-1.5 text-xs tabular-nums">
              {advancedCount}
            </span>
          ) : null}
          <span className="ml-auto text-xs font-normal text-muted-foreground group-open:hidden">
            Dates, CVSS and EPSS ranges, source, vendor and product
          </span>
        </summary>
        <div className="grid gap-3 border-t p-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field label="Published from" htmlFor="published_from">
            <Input
              id="published_from"
              type="date"
              name="published_from"
              defaultValue={params.published_from ?? ""}
              className={inputClass}
            />
          </Field>
          <Field label="Published to" htmlFor="published_to">
            <Input
              id="published_to"
              type="date"
              name="published_to"
              defaultValue={params.published_to ?? ""}
              className={inputClass}
            />
          </Field>
          <Field label="Updated from" htmlFor="modified_from">
            <Input
              id="modified_from"
              type="date"
              name="modified_from"
              defaultValue={params.modified_from ?? ""}
              className={inputClass}
            />
          </Field>
          <Field label="Updated to" htmlFor="modified_to">
            <Input
              id="modified_to"
              type="date"
              name="modified_to"
              defaultValue={params.modified_to ?? ""}
              className={inputClass}
            />
          </Field>
          <Field
            label="CVSS score from"
            htmlFor="cvss_min"
            hint="Representative base score; unscored records are excluded."
          >
            <Input
              id="cvss_min"
              type="number"
              name="cvss_min"
              min={0}
              max={10}
              step={0.1}
              inputMode="decimal"
              defaultValue={params.cvss_min ?? ""}
              className={inputClass}
            />
          </Field>
          <Field label="CVSS score to" htmlFor="cvss_max">
            <Input
              id="cvss_max"
              type="number"
              name="cvss_max"
              min={0}
              max={10}
              step={0.1}
              inputMode="decimal"
              defaultValue={params.cvss_max ?? ""}
              className={inputClass}
            />
          </Field>
          <Field label="CPE vendor" htmlFor="vendor" hint="Exact name, e.g. apache">
            <Input
              id="vendor"
              name="vendor"
              defaultValue={params.vendor ?? ""}
              maxLength={255}
              autoComplete="off"
              spellCheck={false}
              className={inputClass}
            />
          </Field>
          <Field label="CPE product" htmlFor="product" hint="Exact name, e.g. http_server">
            <Input
              id="product"
              name="product"
              defaultValue={params.product ?? ""}
              maxLength={255}
              autoComplete="off"
              spellCheck={false}
              className={inputClass}
            />
          </Field>
          <Field label="Source" htmlFor="source">
            <NativeSelect id="source" name="source" defaultValue={params.source ?? ""}>
              <option value="">Any source</option>
              {sources.map((source) => (
                <option key={source} value={source}>
                  {sourceLabel(source)}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field
            label="EPSS probability"
            htmlFor="epss_min"
            hint="Predicted exploitation in 30 days; unscored records are excluded."
          >
            <NativeSelect id="epss_min" name="epss_min" defaultValue={params.epss_min ?? ""}>
              <option value="">Any</option>
              {Object.entries(EPSS_THRESHOLDS).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <div className="flex items-end gap-2 sm:col-span-2 lg:col-span-2 lg:justify-end">
            <Button type="submit" size="sm">
              Apply filters
            </Button>
          </div>
        </div>
      </details>

      <div className="flex flex-wrap items-center justify-end gap-2">
        <label htmlFor="sort" className="text-xs text-muted-foreground">
          Sort by
        </label>
        <NativeSelect
          id="sort"
          name="sort"
          defaultValue={params.sort}
          onChange={submitNow}
          className="w-60"
        >
          {Object.entries(SORT_OPTIONS).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </NativeSelect>
        <label htmlFor="page_size" className="text-xs text-muted-foreground">
          Rows
        </label>
        <NativeSelect
          id="page_size"
          name="page_size"
          defaultValue={String(params.page_size)}
          onChange={submitNow}
          className="w-20"
        >
          {PAGE_SIZES.map((size) => (
            <option key={size} value={size}>
              {size}
            </option>
          ))}
        </NativeSelect>
      </div>
    </form>
  );
}
