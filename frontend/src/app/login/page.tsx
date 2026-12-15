import type { Metadata } from "next";
import { redirect } from "next/navigation";

import { AuthForm } from "@/components/auth-form";
import { AuthFrame } from "@/components/layout/auth-frame";
import { getCurrentUser } from "@/lib/server-api";

export const metadata: Metadata = { title: "Sign in" };

export default async function LoginPage() {
  if ((await getCurrentUser()).kind === "ok") {
    redirect("/");
  }
  return (
    <AuthFrame>
      <AuthForm mode="login" />
    </AuthFrame>
  );
}
