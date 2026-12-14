"use client";

import React, { useState } from "react";
import { KeyRound, Lock, ShieldCheck, X } from "lucide-react";
import { useVault } from "@/lib/client/vault-context";

export function VaultUnlockModal() {
  const {
    unlockModalOpen,
    setUnlockModalOpen,
    unlockWithPassphrase,
    unlockWithRecoveryMnemonic,
    user,
  } = useVault();

  const [mode, setMode] = useState<"passphrase" | "recovery">("passphrase");
  const [passphrase, setPassphrase] = useState("");
  const [mnemonic, setMnemonic] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (!unlockModalOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (mode === "passphrase") {
        await unlockWithPassphrase(passphrase);
        setPassphrase("");
      } else {
        await unlockWithRecoveryMnemonic(mnemonic.trim());
        setMnemonic("");
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Failed to unlock vault. Check your credentials."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-white/90 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="vault-unlock-title"
    >
      <div className="w-full max-w-md rounded-2xl border border-[#dadce0] bg-white p-6 shadow-2xl">
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#fef7e0] text-[#b06000]">
              <Lock className="h-5 w-5" />
            </div>
            <div>
              <h2
                id="vault-unlock-title"
                className="text-lg font-semibold text-[#202124]"
              >
                Unlock PQC Vault
              </h2>
              <p className="text-xs text-[#5f6368]">
                Keys are unwrapped in browser memory only. Never sent to server.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setUnlockModalOpen(false)}
            className="rounded-lg p-1.5 text-[#5f6368] hover:bg-[#f1f3f4] hover:text-[#202124]"
            aria-label="Close unlock modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {user?.role === "OWNER" && (
          <div className="mt-4 flex rounded-lg border border-[#dadce0] bg-white p-1 text-xs">
            <button
              type="button"
              onClick={() => {
                setMode("passphrase");
                setError(null);
              }}
              className={`flex-1 rounded-md py-1.5 font-medium transition ${
                mode === "passphrase"
                  ? "bg-[#f1f3f4] text-[#202124]"
                  : "text-[#5f6368] hover:text-[#202124]"
              }`}
            >
              Vault Passphrase
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("recovery");
                setError(null);
              }}
              className={`flex-1 rounded-md py-1.5 font-medium transition ${
                mode === "recovery"
                  ? "bg-[#f1f3f4] text-[#202124]"
                  : "text-[#5f6368] hover:text-[#202124]"
              }`}
            >
              24-Word Recovery Kit
            </button>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          {mode === "passphrase" ? (
            <div>
              <label
                htmlFor="vault-passphrase-input"
                className="block text-xs font-medium text-[#3c4043]"
              >
                Master Vault Passphrase
              </label>
              <input
                id="vault-passphrase-input"
                type="password"
                required
                autoFocus
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter your 12+ char vault passphrase"
                className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124] placeholder-[#80868b] focus:border-[#1a73e8] focus:outline-none focus:ring-1 focus:ring-[#1a73e8]"
              />
            </div>
          ) : (
            <div>
              <label
                htmlFor="vault-recovery-input"
                className="block text-xs font-medium text-[#3c4043]"
              >
                24-Word BIP-39 Recovery Mnemonic
              </label>
              <textarea
                id="vault-recovery-input"
                required
                rows={3}
                value={mnemonic}
                onChange={(e) => setMnemonic(e.target.value)}
                placeholder="word1 word2 word3 ... word24"
                className="mt-1.5 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 font-mono text-xs text-[#202124] placeholder-[#80868b] focus:border-[#1a73e8] focus:outline-none focus:ring-1 focus:ring-[#1a73e8]"
              />
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-[#fad2cf] bg-[#fce8e6] px-3 py-2 text-xs text-[#c5221f]">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between gap-3 pt-1">
            <div className="flex items-center gap-1.5 text-[11px] text-[#5f6368]">
              <ShieldCheck className="h-3.5 w-3.5 text-[#1967d2]" />
              <span>PBKDF2 600k + AES-256-GCM</span>
            </div>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-xl bg-[#1a73e8] px-4 py-2 text-sm font-medium text-white transition hover:bg-[#1765cc] hover:shadow-md disabled:opacity-50"
            >
              <KeyRound className="h-4 w-4" />
              {loading ? "Unwrapping Keys..." : "Unlock Vault"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
