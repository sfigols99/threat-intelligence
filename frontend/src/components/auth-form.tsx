"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { apiPost, describeApiError } from "@/lib/api";

type Mode = "login" | "register";

const COPY: Record<Mode, { title: string; description: string; submit: string; pending: string }> =
  {
    login: {
      title: "Sign in",
      description: "Use your Threat Intelligence account.",
      submit: "Sign in",
      pending: "Signing in…",
    },
    register: {
      title: "Create an account",
      description: "Passwords need at least 12 characters.",
      submit: "Create account",
      pending: "Creating account…",
    },
  };

export function AuthForm({ mode }: { mode: Mode }) {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const copy = COPY[mode];

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const credentials = {
      email: String(form.get("email") ?? ""),
      password: String(form.get("password") ?? ""),
    };
    setPending(true);
    setError(null);
    try {
      if (mode === "register") {
        await apiPost("/api/v1/auth/register", credentials);
      }
      await apiPost("/api/v1/auth/login", credentials);
      router.replace("/");
      router.refresh();
    } catch (err) {
      setError(describeApiError(err));
      setPending(false);
    }
  }

  return (
    <Card className="w-full max-w-sm">
      <CardHeader>
        <CardTitle>
          <h1 className="text-xl">{copy.title}</h1>
        </CardTitle>
        <CardDescription>{copy.description}</CardDescription>
      </CardHeader>
      <CardContent>
        <form className="grid gap-4" onSubmit={onSubmit}>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          <div className="grid gap-2">
            <Label htmlFor="email">Email</Label>
            <Input
              id="email"
              name="email"
              type="email"
              autoComplete="email"
              required
              maxLength={320}
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="password">Password</Label>
            <Input
              id="password"
              name="password"
              type="password"
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              required
              minLength={mode === "register" ? 12 : undefined}
              maxLength={128}
            />
          </div>
          <Button type="submit" disabled={pending} aria-busy={pending}>
            {pending ? copy.pending : copy.submit}
          </Button>
          <p className="text-center text-sm text-muted-foreground">
            {mode === "login" ? (
              <>
                No account yet?{" "}
                <Link className="underline underline-offset-4" href="/register">
                  Create one
                </Link>
              </>
            ) : (
              <>
                Already registered?{" "}
                <Link className="underline underline-offset-4" href="/login">
                  Sign in
                </Link>
              </>
            )}
          </p>
        </form>
      </CardContent>
    </Card>
  );
}
