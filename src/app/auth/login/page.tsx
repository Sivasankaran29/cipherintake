"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ShieldCheck } from "lucide-react";
import { apiError } from "@/lib/client/api";
import { useVault } from "@/lib/client/vault-context";

export default function LoginPage() {
  const router = useRouter();
  const { refreshSession } = useVault();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ email, authPassword: password }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(apiError(data, "Invalid credentials."));
      }
      await refreshSession();
      if (data.user?.vaultKeyStatus === "UNINITIALIZED") {
        router.push("/vault/setup");
      } else {
        router.push("/dashboard");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign in failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#090d16] px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#0f1624] p-8 shadow-2xl">
        <Link
          href="/"
          className="inline-flex items-center gap-2 text-sm font-semibold text-white"
        >
          <ShieldCheck className="h-5 w-5 text-emerald-400" />
          CipherIntake
        </Link>
        <h1 className="mt-4 text-2xl font-bold text-white">Firm Sign In</h1>
        <p className="mt-1 text-xs text-slate-400">
          Authenticate your session, then unlock your PQC Vault in-browser.
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Work Email
            </label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="jane@acmetax.com"
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-900/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Account Login Password
            </label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-900/80 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-xl bg-emerald-600 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
          >
            {loading ? "Signing In..." : "Sign In"}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-slate-400">
          New firm?{" "}
          <Link
            href="/auth/register"
            className="text-emerald-400 hover:underline"
          >
            Create Firm Workspace
          </Link>
        </p>
      </div>
    </div>
  );
}
