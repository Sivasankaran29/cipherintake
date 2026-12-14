"use client";

import React, { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  CheckCircle2,
  Download,
  KeyRound,
  ShieldCheck,
} from "lucide-react";
import { FirmShell } from "@/components/FirmShell";
import {
  createOwnerVaultBundle,
  createPersonalStaffVault,
  type OwnerVaultKeyBundle,
  type PersonalStaffVaultBundle,
} from "@/lib/crypto";
import { apiError } from "@/lib/client/api";
import { useVault } from "@/lib/client/vault-context";

export default function VaultSetupPage() {
  const router = useRouter();
  const { user, refreshSession, unlockWithPassphrase } = useVault();

  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [step, setStep] = useState<"INPUT" | "RECOVERY" | "DONE">("INPUT");
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [ownerBundle, setOwnerBundle] = useState<OwnerVaultKeyBundle | null>(
    null
  );
  const [staffBundle, setStaffBundle] =
    useState<PersonalStaffVaultBundle | null>(null);
  const [mnemonic, setMnemonic] = useState("");
  const [downloaded, setDownloaded] = useState(false);

  // 3-word confirmation check (indices 2, 11, 20)
  const words = useMemo(() => mnemonic.split(" ").filter(Boolean), [mnemonic]);
  const [w3, setW3] = useState("");
  const [w12, setW12] = useState("");
  const [w21, setW21] = useState("");

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!user) {
      setError("Please sign in first.");
      return;
    }
    if (passphrase.length < 12) {
      setError("Vault Passphrase must be at least 12 characters.");
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setError("Passphrases do not match.");
      return;
    }

    setGenerating(true);
    try {
      if (user.role === "OWNER") {
        const res = await createOwnerVaultBundle({
          firmId: user.firmId,
          userId: user.userId,
          passphrase,
        });
        setOwnerBundle(res.bundle);
        setMnemonic(res.recoveryMnemonic);
        setStep("RECOVERY");
      } else {
        const res = await createPersonalStaffVault({
          firmId: user.firmId,
          staffUserId: user.userId,
          passphrase,
        });
        setStaffBundle(res.bundle);
        setMnemonic(res.recoveryMnemonic);
        setStep("RECOVERY");
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to generate PQC keys."
      );
    } finally {
      setGenerating(false);
    }
  };

  const handleDownloadKit = () => {
    const content = [
      "CIPHERINTAKE — POST-QUANTUM VAULT RECOVERY KIT",
      `Firm: ${user?.firmName ?? ""}`,
      `User: ${user?.email ?? ""}`,
      `Generated: ${new Date().toISOString()}`,
      "",
      "24-WORD BIP-39 RECOVERY MNEMONIC (KEEP OFFLINE & CONFIDENTIAL):",
      mnemonic,
      "",
      "WARNING: CipherIntake servers NEVER store this phrase.",
    ].join("\n");

    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cipherintake-recovery-kit-${user?.firmId ?? "vault"}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    setDownloaded(true);
  };

  const handleFinalize = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (words.length !== 24) {
      setError("Invalid 24-word mnemonic.");
      return;
    }
    if (
      w3.trim().toLowerCase() !== words[2] ||
      w12.trim().toLowerCase() !== words[11] ||
      w21.trim().toLowerCase() !== words[20]
    ) {
      setError("Confirmation words do not match your 24-word Recovery Kit.");
      return;
    }

    setGenerating(true);
    try {
      const res = await fetch(ownerBundle ? "/api/v1/vault/initialize" : "/api/v1/vault/staff-initialize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify(ownerBundle ?? staffBundle),
      });
      const data = await res.json();
      if (!res.ok) {
        const msg =
          typeof data.error === "string"
            ? data.error
            : data.error?.message ?? "Failed to initialize vault on server.";
        throw new Error(msg);
      }
      await refreshSession();
      await unlockWithPassphrase(passphrase);
      setStep("DONE");
      router.push("/dashboard");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Vault initialization failed."
      );
    } finally {
      setGenerating(false);
    }
  };

  return (
    <FirmShell>
      <div className="mx-auto max-w-2xl rounded-2xl border border-[#dadce0] bg-white p-8">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#e8f0fe] text-[#1967d2]">
            <KeyRound className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-[#202124]">
              Initialize Post-Quantum Vault
            </h1>
            <p className="text-xs text-[#5f6368]">
              Generates ML-KEM-768 + X25519 & ML-DSA-65 + Ed25519 keys locally
              in your browser.
            </p>
          </div>
        </div>

        {step === "INPUT" && (
          <form onSubmit={handleGenerate} className="mt-6 space-y-4">
            <div>
              <label className="block text-xs font-medium text-[#3c4043]">
                Master Vault Passphrase (min 12 chars)
              </label>
              <input
                type="password"
                required
                minLength={12}
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="High-entropy passphrase (never sent to server)"
                className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124] placeholder-[#80868b] focus:border-[#1a73e8] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#3c4043]">
                Confirm Vault Passphrase
              </label>
              <input
                type="password"
                required
                minLength={12}
                value={confirmPassphrase}
                onChange={(e) => setConfirmPassphrase(e.target.value)}
                className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124] focus:border-[#1a73e8] focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-[#fad2cf] bg-[#fce8e6] px-3 py-2 text-xs text-[#c5221f]">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={generating}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-[#1a73e8] py-2.5 text-sm font-semibold text-white transition hover:bg-[#1765cc] hover:shadow-md disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" />
              {generating
                ? "Generating PQC Keypairs (PBKDF2 600k + ML-KEM-768 + ML-DSA-65)..."
                : "Generate Post-Quantum Vault Keys"}
            </button>
          </form>
        )}

        {step === "RECOVERY" && (
          <form onSubmit={handleFinalize} className="mt-6 space-y-5">
            <div className="rounded-xl border border-[#feefc3] bg-[#fef7e0] p-4 text-xs text-[#8a4b00]">
              <strong>Mandatory 24-Word BIP-39 Recovery Kit:</strong> Download
              and store this offline. If you forget your Vault Passphrase,
              CipherIntake cannot recover your keys.
            </div>

            <div className="grid grid-cols-3 gap-2 rounded-xl border border-[#dadce0] bg-[#f8f9fa] p-4 font-mono text-xs sm:grid-cols-4">
              {words.map((word, i) => (
                <div key={`${word}-${i}`} className="text-[#202124]">
                  <span className="mr-1.5 text-[#5f6368]">{i + 1}.</span>
                  {word}
                </div>
              ))}
            </div>

            <button
              type="button"
              onClick={handleDownloadKit}
              className="inline-flex items-center gap-2 rounded-xl border border-[#dadce0] bg-white px-4 py-2 text-xs font-medium text-[#202124] hover:bg-[#f1f3f4]"
            >
              <Download className="h-4 w-4 text-[#1967d2]" />
              {downloaded
                ? "Recovery Kit Downloaded"
                : "Download Recovery Kit (.txt)"}
            </button>

            <div className="grid gap-3 pt-2 sm:grid-cols-3">
              <div>
                <label className="block text-[11px] text-[#5f6368]">
                  Confirm Word #3
                </label>
                <input
                  type="text"
                  required
                  value={w3}
                  onChange={(e) => setW3(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[#dadce0] bg-white px-3 py-2 font-mono text-xs text-[#202124]"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[#5f6368]">
                  Confirm Word #12
                </label>
                <input
                  type="text"
                  required
                  value={w12}
                  onChange={(e) => setW12(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[#dadce0] bg-white px-3 py-2 font-mono text-xs text-[#202124]"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[#5f6368]">
                  Confirm Word #21
                </label>
                <input
                  type="text"
                  required
                  value={w21}
                  onChange={(e) => setW21(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-[#dadce0] bg-white px-3 py-2 font-mono text-xs text-[#202124]"
                />
              </div>
            </div>

            {error && (
              <div className="rounded-lg border border-[#fad2cf] bg-[#fce8e6] px-3 py-2 text-xs text-[#c5221f]">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={generating || !downloaded}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-[#1a73e8] py-2.5 text-sm font-semibold text-white transition hover:bg-[#1765cc] hover:shadow-md disabled:opacity-50"
            >
              <CheckCircle2 className="h-4 w-4" />
              {generating
                ? "Uploading Public Keys & Encrypted Keyring..."
                : "Confirm Recovery Kit & Activate Vault"}
            </button>
          </form>
        )}
      </div>
    </FirmShell>
  );
}
