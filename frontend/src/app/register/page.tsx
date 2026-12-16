import type { Metadata } from "next";
import { redirect } from "next/navigation";

import { AuthForm } from "@/components/auth-form";
import { AuthFrame } from "@/components/layout/auth-frame";
import { getCurrentUser } from "@/lib/server-api";

export const metadata: Metadata = { title: "Create account" };

export default async function RegisterPage() {
  if ((await getCurrentUser()).kind === "ok") {
    redirect("/");
  }
  return (
    <AuthFrame>
      <AuthForm mode="register" />
    </AuthFrame>
  );
}
