"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  CheckCircle2,
  FileCheck2,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { PqcShieldBadge } from "@/components/PqcBadges";

const DEFENSE_TABS = [
  {
    id: "hndl",
    title: "Harvest-Now, Decrypt-Later (HNDL)",
    threat:
      "Adversaries archive TLS traffic and cloud storage blobs today, waiting for quantum computers (Shor's algorithm) to break RSA/ECC keys.",
    defense:
      "Every file DEK is wrapped in-browser using Hybrid Post-Quantum KEM (NIST FIPS 203 ML-KEM-768 + X25519) combined via HKDF-SHA-256.",
    proof: "100% of .cipherintake.enc blobs are quantum-resistant at rest.",
  },
  {
    id: "breach",
    title: "Server / Database Breach",
    threat:
      "Traditional portals decrypt uploads on the backend for scanning/previewing, exposing client PII during a server or bucket breach.",
    defense:
      "CipherIntake is strictly server-blind. Filenames, client names, rejection notes, and file bytes are encrypted in-browser before upload.",
    proof: "Server stores only opaque Base64 ciphertexts and SHA-256 token hashes.",
  },
  {
    id: "tamper",
    title: "Receipt & Audit Tampering",
    threat:
      "Mutable database timestamps cannot prove when a compliance document was submitted or whether it was altered.",
    defense:
      "Two-stage Hybrid PQC signatures (FIPS 204 ML-DSA-65 + Ed25519) bind every submission to a hash-chained transparency log.",
    proof: "Verifiable offline or online at /verify without exposing the document.",
  },
];

export default function LandingPage() {
  const [activeTab, setActiveTab] = useState(DEFENSE_TABS[0]!.id);
  const currentDefense =
    DEFENSE_TABS.find((t) => t.id === activeTab) ?? DEFENSE_TABS[0]!;

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100">
      <header className="border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-4 sm:px-6">
          <div className="flex items-center gap-2.5 text-lg font-semibold text-white">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <ShieldCheck className="h-4 w-4" />
            </span>
            <span>CipherIntake</span>
          </div>
          <div className="flex items-center gap-3">
            <Link
              href="/verify"
              className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800 hover:text-white"
            >
              Verify Receipt
            </Link>
            <Link
              href="/auth/login"
              className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800 hover:text-white"
            >
              Sign In
            </Link>
            <Link
              href="/auth/register"
              className="rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-500"
            >
              Create Firm Vault
            </Link>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-16 sm:px-6">
        <div className="max-w-3xl space-y-6">
          <PqcShieldBadge />
          <h1 className="text-4xl font-bold tracking-tight text-white sm:text-5xl">
            Post-Quantum Zero-Knowledge Client Document Intake
          </h1>
          <p className="text-base leading-relaxed text-slate-400 sm:text-lg">
            Collect sensitive tax, legal, KYC/AML, and medical documents from
            external clients with zero-account friction. Every file is
            validated locally, encrypted in-browser with{" "}
            <span className="text-slate-200">
              ML-KEM-768 + X25519 + AES-256-GCM
            </span>
            , and attested with{" "}
            <span className="text-slate-200">ML-DSA-65 + Ed25519</span>{" "}
            receipts.
          </p>
          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Link
              href="/auth/register"
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-emerald-500"
            >
              Initialize Firm Vault
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              href="/auth/login"
              className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-5 py-3 text-sm font-semibold text-slate-200 transition hover:bg-slate-800"
            >
              <KeyRound className="h-4 w-4 text-slate-400" />
              Firm Sign In
            </Link>
            <Link
              href="/verify"
              className="inline-flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-900/50 px-5 py-3 text-sm font-medium text-cyan-300 transition hover:border-cyan-500/40 hover:bg-slate-900"
            >
              <FileCheck2 className="h-4 w-4" />
              Verify .cipherintake-receipt.json
            </Link>
          </div>
        </div>

        <section className="mt-16 grid gap-4 sm:grid-cols-3">
          <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-6">
            <Lock className="h-6 w-6 text-emerald-400" />
            <h2 className="mt-4 text-base font-semibold text-white">
              True Server-Blind Storage
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Passphrases, recovery keys, filenames, client names, and
              documents never leave the browser in plaintext.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-6">
            <ShieldAlert className="h-6 w-6 text-cyan-400" />
            <h2 className="mt-4 text-base font-semibold text-white">
              Local Pre-Flight Gatekeeper
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Magic-byte signature inspection, PDF page counting, and image
              resolution checks run locally before encryption.
            </p>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-6">
            <CheckCircle2 className="h-6 w-6 text-amber-400" />
            <h2 className="mt-4 text-base font-semibold text-white">
              Two-Stage PQC Receipts
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Clients receive an ML-DSA-65 + Ed25519 intake attestation,
              upgraded to Firm Countersigned upon approval.
            </p>
          </div>
        </section>

        <section className="mt-16 rounded-2xl border border-slate-800 bg-[#0f1624] p-6 sm:p-8">
          <h2 className="text-lg font-semibold text-white">
            Interactive Cyberattack Defense Overview
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Select a threat vector to inspect CipherIntake&apos;s cryptographic
            mitigation.
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            {DEFENSE_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-xl px-4 py-2 text-xs font-medium transition ${
                  activeTab === tab.id
                    ? "bg-emerald-600 text-white"
                    : "border border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800"
                }`}
              >
                {tab.title}
              </button>
            ))}
          </div>

          <div className="mt-6 grid gap-4 sm:grid-cols-3">
            <div className="rounded-xl border border-rose-500/20 bg-rose-500/5 p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-rose-400">
                Threat Vector
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">
                {currentDefense.threat}
              </p>
            </div>
            <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
                PQC Defense
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">
                {currentDefense.defense}
              </p>
            </div>
            <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-cyan-400">
                Verifiable Guarantee
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">
                {currentDefense.proof}
              </p>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
