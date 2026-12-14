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
    <div className="flex min-h-screen items-center justify-center bg-[#f8f9fa] px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-[#dadce0] bg-white p-8 shadow-2xl">
        <Link
          href="/"
          className="inline-flex items-center gap-2 text-sm font-semibold text-[#202124]"
        >
          <ShieldCheck className="h-5 w-5 text-[#1967d2]" />
          CipherIntake
        </Link>
        <h1 className="mt-4 text-2xl font-bold text-[#202124]">Firm Sign In</h1>
        <p className="mt-1 text-xs text-[#5f6368]">
          Authenticate your session, then unlock your PQC Vault in-browser.
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label className="block text-xs font-medium text-[#3c4043]">
              Work Email
            </label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="jane@acmetax.com"
              className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124] placeholder-[#80868b] focus:border-[#1a73e8] focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[#3c4043]">
              Account Login Password
            </label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124] placeholder-[#80868b] focus:border-[#1a73e8] focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-[#fad2cf] bg-[#fce8e6] px-3 py-2 text-xs text-[#c5221f]">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-xl bg-[#1a73e8] py-2.5 text-sm font-semibold text-white transition hover:bg-[#1765cc] hover:shadow-md disabled:opacity-50"
          >
            {loading ? "Signing In..." : "Sign In"}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-[#5f6368]">
          New firm?{" "}
          <Link
            href="/auth/register"
            className="text-[#1967d2] hover:underline"
          >
            Create Firm Workspace
          </Link>
        </p>
      </div>
    </div>
  );
}
