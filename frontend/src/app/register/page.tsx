import type { Metadata } from "next";
import { redirect } from "next/navigation";

import { AuthForm } from "@/components/auth-form";
import { getCurrentUser } from "@/lib/server-api";

export const metadata: Metadata = { title: "Create account" };

export default async function RegisterPage() {
  if ((await getCurrentUser()).kind === "ok") {
    redirect("/");
  }
  return (
    <main className="flex min-h-dvh items-center justify-center px-4">
      <AuthForm mode="register" />
    </main>
  );
}
