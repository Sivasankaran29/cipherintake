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
    <div className="min-h-screen bg-[#f8f9fa] text-[#202124]">
      <header className="border-b border-[#dadce0] bg-white/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-4 sm:px-6">
          <div className="flex items-center gap-2.5 text-lg font-semibold text-[#202124]">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#e8f0fe] text-[#1967d2] ring-1 ring-[#d2e3fc]">
              <ShieldCheck className="h-4 w-4" />
            </span>
            <span>CipherIntake</span>
          </div>
          <div className="flex items-center gap-3">
            <Link href="#pricing" className="rounded-lg px-3 py-1.5 text-xs font-medium text-[#3c4043] transition hover:bg-[#f1f3f4] hover:text-[#202124]">Pricing</Link>
            <Link
              href="/verify"
              className="rounded-lg px-3 py-1.5 text-xs font-medium text-[#3c4043] transition hover:bg-[#f1f3f4] hover:text-[#202124]"
            >
              Verify Receipt
            </Link>
            <Link
              href="/auth/login"
              className="rounded-lg px-3 py-1.5 text-xs font-medium text-[#3c4043] transition hover:bg-[#f1f3f4] hover:text-[#202124]"
            >
              Sign In
            </Link>
            <Link
              href="/auth/register"
              className="rounded-lg bg-[#1a73e8] px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-[#1765cc] hover:shadow-md"
            >
              Create Firm Vault
            </Link>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-16 sm:px-6">
        <div className="max-w-3xl space-y-6">
          <PqcShieldBadge />
          <h1 className="text-4xl font-bold tracking-tight text-[#202124] sm:text-5xl">
            Post-Quantum Zero-Knowledge Client Document Intake
          </h1>
          <p className="text-base leading-relaxed text-[#5f6368] sm:text-lg">
            Collect sensitive tax, legal, KYC/AML, and medical documents from
            external clients with zero-account friction. Every file is
            validated locally, encrypted in-browser with{" "}
            <span className="text-[#202124]">
              ML-KEM-768 + X25519 + AES-256-GCM
            </span>
            , and attested with{" "}
            <span className="text-[#202124]">ML-DSA-65 + Ed25519</span>{" "}
            receipts.
          </p>
          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Link
              href="/auth/register"
              className="inline-flex items-center gap-2 rounded-xl bg-[#1a73e8] px-5 py-3 text-sm font-semibold text-white transition hover:bg-[#1765cc] hover:shadow-md"
            >
              Initialize Firm Vault
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              href="/auth/login"
              className="inline-flex items-center gap-2 rounded-xl border border-[#dadce0] bg-white px-5 py-3 text-sm font-semibold text-[#202124] transition hover:bg-[#f1f3f4]"
            >
              <KeyRound className="h-4 w-4 text-[#5f6368]" />
              Firm Sign In
            </Link>
            <Link
              href="/verify"
              className="inline-flex items-center gap-2 rounded-xl border border-[#dadce0] bg-white px-5 py-3 text-sm font-medium text-[#188038] transition hover:border-[#ceead6] hover:bg-white"
            >
              <FileCheck2 className="h-4 w-4" />
              Verify .cipherintake-receipt.json
            </Link>
          </div>
        </div>

        <section className="mt-16 grid gap-4 sm:grid-cols-3">
          <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
            <Lock className="h-6 w-6 text-[#1967d2]" />
            <h2 className="mt-4 text-base font-semibold text-[#202124]">
              True Server-Blind Storage
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-[#5f6368]">
              Passphrases, recovery keys, filenames, client names, and
              documents never leave the browser in plaintext.
            </p>
          </div>
          <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
            <ShieldAlert className="h-6 w-6 text-[#188038]" />
            <h2 className="mt-4 text-base font-semibold text-[#202124]">
              Local Pre-Flight Gatekeeper
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-[#5f6368]">
              Magic-byte signature inspection, PDF page counting, and image
              resolution checks run locally before encryption.
            </p>
          </div>
          <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
            <CheckCircle2 className="h-6 w-6 text-[#b06000]" />
            <h2 className="mt-4 text-base font-semibold text-[#202124]">
              Two-Stage PQC Receipts
            </h2>
            <p className="mt-2 text-xs leading-relaxed text-[#5f6368]">
              Clients receive an ML-DSA-65 + Ed25519 intake attestation,
              upgraded to Firm Countersigned upon approval.
            </p>
          </div>
        </section>

        <section className="mt-16 rounded-2xl border border-[#dadce0] bg-white p-6 sm:p-8">
          <h2 className="text-lg font-semibold text-[#202124]">
            Interactive Cyberattack Defense Overview
          </h2>
          <p className="mt-1 text-xs text-[#5f6368]">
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
                    ? "bg-[#1a73e8] text-white"
                    : "border border-[#dadce0] bg-white text-[#3c4043] hover:bg-[#f1f3f4]"
                }`}
              >
                {tab.title}
              </button>
            ))}
          </div>

          <div className="mt-6 grid gap-4 sm:grid-cols-3">
            <div className="rounded-xl border border-[#fad2cf] bg-[#fce8e6] p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#d93025]">
                Threat Vector
              </div>
              <p className="mt-2 text-xs leading-relaxed text-[#3c4043]">
                {currentDefense.threat}
              </p>
            </div>
            <div className="rounded-xl border border-[#d2e3fc] bg-[#e8f0fe] p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#1967d2]">
                PQC Defense
              </div>
              <p className="mt-2 text-xs leading-relaxed text-[#3c4043]">
                {currentDefense.defense}
              </p>
            </div>
            <div className="rounded-xl border border-[#ceead6] bg-[#e6f4ea] p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#188038]">
                Verifiable Guarantee
              </div>
              <p className="mt-2 text-xs leading-relaxed text-[#3c4043]">
                {currentDefense.proof}
              </p>
            </div>
          </div>
        </section>
        <section id="pricing" className="mx-auto max-w-5xl px-4 py-14 sm:px-6">
          <h2 className="text-center text-2xl font-semibold text-[#202124]">Simple pricing</h2>
          <p className="mt-1 text-center text-sm text-[#5f6368]">Start free. No card needed.</p>
          <div className="mt-8 grid gap-4 md:grid-cols-2">
            <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
              <h3 className="text-lg font-semibold">Free</h3>
              <p className="mt-2 text-3xl font-semibold">$0</p>
              <p className="text-sm text-[#5f6368]">1 GB encrypted storage</p>
              <ul className="mt-4 space-y-1.5 text-sm text-[#3c4043]">
                <li>✓ Unlimited client portal links</li>
                <li>✓ Post-quantum signed receipts</li>
                <li>✓ Public receipt verifier</li>
              </ul>
              <Link href="/auth/register" className="mt-5 block rounded-full border border-[#dadce0] py-2.5 text-center text-sm font-semibold text-[#1a73e8] hover:bg-[#e8f0fe]">
                Get started free
              </Link>
            </div>
            <div className="rounded-2xl border border-[#1a73e8] bg-white p-6 ring-1 ring-[#d2e3fc]">
              <h3 className="text-lg font-semibold">Pro</h3>
              <p className="mt-2 text-3xl font-semibold">$20<span className="text-sm font-normal text-[#5f6368]"> / month</span></p>
              <p className="text-sm text-[#5f6368]">100 GB encrypted storage</p>
              <ul className="mt-4 space-y-1.5 text-sm text-[#3c4043]">
                <li>✓ Everything in Free</li>
                <li>✓ Staff reviewers &amp; audit exports</li>
                <li>✓ Priority support · pay with Google Pay</li>
              </ul>
              <Link href="/auth/register" className="mt-5 block rounded-full bg-[#1a73e8] py-2.5 text-center text-sm font-semibold text-white hover:bg-[#1765cc]">
                Start free, upgrade anytime
              </Link>
            </div>
          </div>
        </section>

      </main>
    </div>
  );
}
