"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ShieldCheck } from "lucide-react";
import { useVault } from "@/lib/client/vault-context";

export default function RegisterPage() {
  const router = useRouter();
  const { refreshSession } = useVault();
  const [firmName, setFirmName] = useState("");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/v1/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ firmName, fullName, email, authPassword: password }),
      });
      const text = await res.text();
      let data: { error?: string | { message?: string } } = {};
      try {
        data = text ? (JSON.parse(text) as typeof data) : {};
      } catch {
        throw new Error(`Server error (${res.status}): ${text.slice(0, 140) || "Empty response"}`);
      }
      if (!res.ok) {
        const msg =
          typeof data.error === "string"
            ? data.error
            : data.error?.message ?? `Registration failed (${res.status}).`;
        throw new Error(msg);
      }
      await refreshSession();
      router.push("/vault/setup");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed.");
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
        <h1 className="mt-4 text-2xl font-bold text-[#202124]">
          Create Firm Workspace
        </h1>
        <p className="mt-1 text-xs text-[#5f6368]">
          Step 1 of 2: Register your firm account. Next, you will generate your
          Post-Quantum Vault keys in-browser.
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label className="block text-xs font-medium text-[#3c4043]">
              Firm / Organization Name
            </label>
            <input
              type="text"
              required
              minLength={2}
              value={firmName}
              onChange={(e) => setFirmName(e.target.value)}
              placeholder="Acme Tax & Advisory LLP"
              className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124] placeholder-[#80868b] focus:border-[#1a73e8] focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[#3c4043]">
              Your Full Name
            </label>
            <input
              type="text"
              required
              minLength={2}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="Jane Doe"
              className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124] placeholder-[#80868b] focus:border-[#1a73e8] focus:outline-none"
            />
          </div>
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
              Account Login Password (min 10 chars)
            </label>
            <input
              type="password"
              required
              minLength={10}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Distinct from your Vault Passphrase"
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
            {loading ? "Creating Workspace..." : "Continue to PQC Vault Setup"}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-[#5f6368]">
          Already have a workspace?{" "}
          <Link href="/auth/login" className="text-[#1967d2] hover:underline">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
