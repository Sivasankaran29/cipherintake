"use client";

import React, { useState } from "react";
import Link from "next/link";
import { apiError } from "@/lib/client/api";
import {
  CheckCircle2,
  FileCheck2,
  Search,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  verifyReceiptOffline,
  type SignedReceiptEnvelope,
} from "@/lib/crypto";

export default function VerifyPage() {
  const [receiptJson, setReceiptJson] = useState("");
  const [receiptIdInput, setReceiptIdInput] = useState("");
  const [localFile, setLocalFile] = useState<File | null>(null);
  const [offlineResult, setOfflineResult] = useState<{
    valid: boolean;
    witnessMlDsa65: boolean;
    witnessEd25519: boolean;
    firmCountersig: boolean | null;
    fileCommitmentMatch: boolean | null;
    errors: string[];
  } | null>(null);
  const [onlineResult, setOnlineResult] = useState<Record<string, unknown> | null>(
    null
  );
  const [error, setError] = useState<string | null>(null);

  const handleVerifyOffline = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setOfflineResult(null);
    try {
      const parsed = JSON.parse(receiptJson) as SignedReceiptEnvelope;
      let localPlaintextFilesBySubmissionId:
        | Record<string, Uint8Array>
        | undefined;
      if (localFile && parsed.clientLocalDisclosure?.items?.[0]) {
        const subId = parsed.clientLocalDisclosure.items[0].submissionId;
        localPlaintextFilesBySubmissionId = {
          [subId]: new Uint8Array(await localFile.arrayBuffer()),
        };
      }
      const res = await verifyReceiptOffline({
        receipt: parsed,
        localPlaintextFilesBySubmissionId,
      });
      setOfflineResult({
        valid: res.valid,
        witnessMlDsa65: res.intakeAttestationValid,
        witnessEd25519: res.intakeAttestationValid,
        firmCountersig: res.firmCountersignatureValid,
        fileCommitmentMatch: res.plaintextCommitmentsValid,
        errors: res.errors,
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Invalid receipt JSON."
      );
    }
  };

  const handleVerifyOnline = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setOnlineResult(null);
    try {
      const res = await fetch(`/api/v1/verify/${receiptIdInput.trim()}`);
      const data = await res.json();
      if (!res.ok) throw new Error(apiError(data, "Receipt not found."));
      setOnlineResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Online lookup failed.");
    }
  };

  return (
    <div className="min-h-screen bg-[#f8f9fa] px-4 py-10 text-[#202124]">
      <div className="mx-auto max-w-4xl space-y-6">
        <div className="flex items-center justify-between">
          <Link
            href="/"
            className="inline-flex items-center gap-2 text-lg font-bold text-[#202124]"
          >
            <ShieldCheck className="h-5 w-5 text-[#1967d2]" />
            CipherIntake Receipt Verifier
          </Link>
          <Link
            href="/dashboard"
            className="text-xs text-[#5f6368] hover:text-[#202124]"
          >
            Firm Dashboard →
          </Link>
        </div>

        <div className="grid gap-6 md:grid-cols-2">
          <form
            onSubmit={handleVerifyOffline}
            className="space-y-4 rounded-2xl border border-[#dadce0] bg-white p-6"
          >
            <div className="flex items-center gap-2 text-base font-semibold text-[#202124]">
              <FileCheck2 className="h-5 w-5 text-[#1967d2]" />
              Offline PQC Receipt Verification
            </div>
            <p className="text-xs text-[#5f6368]">
              Verifies ML-DSA-65 + Ed25519 signatures and optional local file
              commitment entirely in your browser.
            </p>
            <textarea
              rows={6}
              required
              value={receiptJson}
              onChange={(e) => setReceiptJson(e.target.value)}
              placeholder="Paste .cipherintake-receipt.json contents here..."
              className="w-full rounded-xl border border-[#dadce0] bg-[#f8f9fa] p-3 font-mono text-[11px] text-[#202124]"
            />
            <div>
              <label className="block text-xs text-[#5f6368]">
                Optional: Select Original File (Zero-Upload Commitment Match)
              </label>
              <input
                type="file"
                onChange={(e) => setLocalFile(e.target.files?.[0] ?? null)}
                className="mt-1.5 block w-full text-xs text-[#5f6368]"
              />
            </div>
            <button
              type="submit"
              className="w-full rounded-xl bg-[#1a73e8] py-2.5 text-xs font-semibold text-white hover:bg-[#1765cc] hover:shadow-md"
            >
              Verify Signatures Offline
            </button>
          </form>

          <form
            onSubmit={handleVerifyOnline}
            className="space-y-4 rounded-2xl border border-[#dadce0] bg-white p-6"
          >
            <div className="flex items-center gap-2 text-base font-semibold text-[#202124]">
              <Search className="h-5 w-5 text-[#188038]" />
              Online Transparency Anchor Lookup
            </div>
            <p className="text-xs text-[#5f6368]">
              Check if a Receipt ID is anchored in the server&apos;s
              hash-chained audit log.
            </p>
            <input
              type="text"
              required
              value={receiptIdInput}
              onChange={(e) => setReceiptIdInput(e.target.value)}
              placeholder="rcpt_01J..."
              className="w-full rounded-xl border border-[#dadce0] bg-[#f8f9fa] px-3.5 py-2.5 font-mono text-xs text-[#202124]"
            />
            <button
              type="submit"
              className="w-full rounded-xl border border-[#ceead6] bg-[#e6f4ea] py-2.5 text-xs font-semibold text-[#188038] hover:bg-[#ceead6]"
            >
              Check Server Anchor
            </button>

            {onlineResult && typeof onlineResult.receiptId === "string" && (
              <Link
                href={`/verify/${onlineResult.receiptId}`}
                className="inline-flex text-xs font-medium text-[#1967d2] underline"
              >
                Open printable certificate (Save as PDF)
              </Link>
            )}
            {onlineResult && (
              <pre className="max-h-60 overflow-auto rounded-xl border border-[#dadce0] bg-[#f8f9fa] p-3 font-mono text-[11px] text-[#1967d2]">
                {JSON.stringify(onlineResult, null, 2)}
              </pre>
            )}
          </form>
        </div>

        {error && (
          <div className="rounded-xl border border-[#fad2cf] bg-[#fce8e6] p-4 text-xs text-[#c5221f]">
            {error}
          </div>
        )}

        {offlineResult && (
          <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
            <div className="flex items-center gap-2 text-base font-bold">
              {offlineResult.valid ? (
                <>
                  <CheckCircle2 className="h-5 w-5 text-[#1967d2]" />
                  <span className="text-[#1967d2]">
                    Cryptographic Verification PASSED
                  </span>
                </>
              ) : (
                <>
                  <XCircle className="h-5 w-5 text-[#d93025]" />
                  <span className="text-[#c5221f]">
                    Cryptographic Verification FAILED
                  </span>
                </>
              )}
            </div>
            <div className="mt-4 grid gap-3 text-xs sm:grid-cols-2">
              <div className="rounded-xl border border-[#dadce0] bg-white p-3">
                Witness ML-DSA-65:{" "}
                <strong
                  className={
                    offlineResult.witnessMlDsa65
                      ? "text-[#1967d2]"
                      : "text-[#d93025]"
                  }
                >
                  {offlineResult.witnessMlDsa65 ? "PASS" : "FAIL"}
                </strong>
              </div>
              <div className="rounded-xl border border-[#dadce0] bg-white p-3">
                Witness Ed25519:{" "}
                <strong
                  className={
                    offlineResult.witnessEd25519
                      ? "text-[#1967d2]"
                      : "text-[#d93025]"
                  }
                >
                  {offlineResult.witnessEd25519 ? "PASS" : "FAIL"}
                </strong>
              </div>
              <div className="rounded-xl border border-[#dadce0] bg-white p-3">
                Firm Countersignature:{" "}
                <strong>
                  {offlineResult.firmCountersig === null
                    ? "NOT APPLICABLE (Stage 1)"
                    : offlineResult.firmCountersig
                      ? "PASS"
                      : "FAIL"}
                </strong>
              </div>
              <div className="rounded-xl border border-[#dadce0] bg-white p-3">
                Local File Commitment:{" "}
                <strong>
                  {offlineResult.fileCommitmentMatch === null
                    ? "NOT TESTED"
                    : offlineResult.fileCommitmentMatch
                      ? "MATCH"
                      : "MISMATCH"}
                </strong>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
