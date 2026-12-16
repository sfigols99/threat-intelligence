"use client";

import { PlusIcon, SearchIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useId, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { KIND_HINTS, KIND_LABELS, targetLabel } from "@/components/watchlist/labels";
import { ApiError, apiGet, apiPost } from "@/lib/api";
import type { Technology, WatchKind, WatchTarget } from "@/lib/api-types";
import { formatCount } from "@/lib/format";
import { buildQuery } from "@/lib/query";
import { cn } from "@/lib/utils";

const KINDS: WatchKind[] = ["product", "vendor", "ecosystem", "keyword"];
const DEBOUNCE_MS = 250;

type Suggestions =
  | { state: "idle" }
  | { state: "loading" }
  | { state: "ready"; items: Technology[] }
  | { state: "error" };

function describeAddError(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 409) {
      return error.detail === "Watchlist limit reached"
        ? "Your watchlist is full. Remove an entry first."
        : "You already follow this technology.";
    }
    if (error.status === 422) {
      return "This value is not valid for the selected kind.";
    }
  }
  return "The entry could not be added. Try again.";
}

function payloadFor(kind: WatchKind, value: string, suggestion?: Technology): Partial<WatchTarget> {
  if (suggestion) {
    return {
      kind,
      vendor: suggestion.vendor ?? undefined,
      product: suggestion.product ?? undefined,
      ecosystem: suggestion.ecosystem ?? undefined,
    } as Partial<WatchTarget>;
  }
  if (kind === "keyword") return { kind, keyword: value };
  if (kind === "vendor") return { kind, vendor: value };
  return { kind, ecosystem: value };
}

export function AddTechnology({ disabled = false }: { disabled?: boolean }) {
  const router = useRouter();
  const inputId = useId();
  const [kind, setKind] = useState<WatchKind>("product");
  const [value, setValue] = useState("");
  const [suggestions, setSuggestions] = useState<Suggestions>({ state: "idle" });
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<{ tone: "ok" | "error"; text: string } | null>(null);

  const term = value.trim();
  const searchable = kind !== "keyword" && term.length >= 2;

  useEffect(() => {
    if (!searchable) {
      return;
    }
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      setSuggestions({ state: "loading" });
      apiGet<Technology[]>(
        `/api/v1/technologies${buildQuery({ q: term, kind, limit: 8 })}`,
        controller.signal,
      )
        .then((items) => setSuggestions({ state: "ready", items }))
        .catch((error: unknown) => {
          if (!(error instanceof DOMException && error.name === "AbortError")) {
            setSuggestions({ state: "error" });
          }
        });
    }, DEBOUNCE_MS);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [term, kind, searchable]);

  async function add(entry: Partial<WatchTarget>) {
    setPending(true);
    setMessage(null);
    try {
      await apiPost("/api/v1/watchlist", entry);
      setMessage({ tone: "ok", text: `Now following ${targetLabel(entry as WatchTarget)}.` });
      setValue("");
      setSuggestions({ state: "idle" });
      router.refresh();
    } catch (error) {
      setMessage({ tone: "error", text: describeAddError(error) });
    } finally {
      setPending(false);
    }
  }

  const visible = searchable ? suggestions : ({ state: "idle" } as Suggestions);
  const manualAllowed = (kind === "vendor" || kind === "ecosystem") && /^\S{1,255}$/.test(term);

  return (
    <div className="grid gap-3">
      <div role="radiogroup" aria-label="Kind of technology" className="flex flex-wrap gap-1">
        {KINDS.map((item) => (
          <button
            key={item}
            type="button"
            role="radio"
            aria-checked={kind === item}
            onClick={() => {
              setKind(item);
              setSuggestions({ state: "idle" });
              setMessage(null);
            }}
            className={cn(
              "rounded-md border px-2.5 py-1 text-sm transition-colors hover:bg-accent",
              kind === item && "border-primary/60 bg-primary/10 font-medium",
            )}
          >
            {KIND_LABELS[item]}
          </button>
        ))}
      </div>
      <form
        className="flex gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          if (kind === "keyword" && term.length >= 2) {
            void add(payloadFor("keyword", term));
          } else if (manualAllowed) {
            void add(payloadFor(kind, term.toLowerCase()));
          }
        }}
      >
        <div className="relative min-w-0 flex-1">
          <SearchIcon
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
          />
          <label htmlFor={inputId} className="sr-only">
            {kind === "keyword" ? "Keyword to follow" : `Search ${KIND_LABELS[kind].toLowerCase()} names`}
          </label>
          <Input
            id={inputId}
            value={value}
            onChange={(event) => setValue(event.target.value)}
            maxLength={kind === "keyword" ? 100 : 255}
            disabled={disabled || pending}
            autoComplete="off"
            spellCheck={false}
            placeholder={
              kind === "keyword" ? "e.g. log4j, ivanti, kubernetes" : "Type at least two characters"
            }
            className="pl-8"
            aria-describedby={`${inputId}-hint`}
          />
        </div>
        {kind === "keyword" ? (
          <Button type="submit" disabled={disabled || pending || term.length < 2}>
            <PlusIcon aria-hidden="true" className="size-4" />
            Follow
          </Button>
        ) : null}
      </form>
      <p id={`${inputId}-hint`} className="text-xs text-muted-foreground">
        {KIND_HINTS[kind]}
      </p>

      {message ? (
        <p
          role={message.tone === "error" ? "alert" : "status"}
          className={cn("text-sm", message.tone === "error" ? "text-destructive" : "text-success")}
        >
          {message.text}
        </p>
      ) : null}

      {kind !== "keyword" ? (
        <div className="grid gap-1" aria-live="polite">
          {visible.state === "loading" ? (
            <p className="text-sm text-muted-foreground">Searching the catalog…</p>
          ) : null}
          {visible.state === "error" ? (
            <p role="alert" className="text-sm text-destructive">
              Suggestions could not be loaded.
            </p>
          ) : null}
          {visible.state === "ready" ? (
            <>
              <p className="sr-only">{`${visible.items.length} suggestions`}</p>
              {visible.items.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No {KIND_LABELS[kind].toLowerCase()} in the catalog matches “{term}”.
                </p>
              ) : (
                <ul className="grid gap-1">
                  {visible.items.map((item) => (
                    <li key={targetLabel(item)}>
                      <button
                        type="button"
                        disabled={disabled || pending}
                        onClick={() => add(payloadFor(kind, term, item))}
                        className="flex w-full items-center justify-between gap-3 rounded-md border px-3 py-1.5 text-left text-sm hover:bg-accent disabled:opacity-50"
                      >
                        <span className="flex items-center gap-2">
                          <PlusIcon aria-hidden="true" className="size-4 text-muted-foreground" />
                          <span className="font-medium">{targetLabel(item)}</span>
                        </span>
                        <span className="text-xs text-muted-foreground tabular-nums">
                          {formatCount(item.vulnerability_count)} vulnerabilities
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </>
          ) : null}
          {manualAllowed && visible.state !== "loading" ? (
            <button
              type="button"
              disabled={disabled || pending}
              onClick={() => add(payloadFor(kind, term.toLowerCase()))}
              className="w-fit text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
            >
              Follow “{term.toLowerCase()}” exactly as typed (it may match nothing yet)
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
