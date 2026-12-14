import type { Metadata } from "next";
import { redirect } from "next/navigation";

import { AuthForm } from "@/components/auth-form";
import { getCurrentUser } from "@/lib/server-api";

export const metadata: Metadata = { title: "Sign in" };

export default async function LoginPage() {
  if ((await getCurrentUser()).kind === "ok") {
    redirect("/");
  }
  return (
    <main className="flex min-h-dvh items-center justify-center px-4">
      <AuthForm mode="login" />
    </main>
  );
}
