"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { apiError } from "@/lib/client/api";
import {
  CheckCircle2,
  Download,
  Lock,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import {
  PqcShieldBadge,
  StatusPill,
  UploadPipelineStepper,
} from "@/components/PqcBadges";
import {
  runLocalPreFlightValidation,
  type AcceptedFormat,
} from "@/lib/client/preflight";
import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  computeSaltedPlaintextCommitment,
  decryptRequestMetadataWithRmk,
  decryptReviewNote,
  encryptFileEnvelope,
  encryptSubmissionMetadata,
  generatePrefixedUlid,
  randomCsprngBytes,
  sha256Hex,
  type EncryptedRequestMetadataEnvelope,
  type RequestMetadataPlaintext,
  type SignedReceiptEnvelope,
} from "@/lib/crypto";

interface PortalItem {
  id: string;
  status: string;
  required: boolean;
  allowMultipleFiles: boolean;
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
  pdfMinPages: number | null;
  pdfMaxPages: number | null;
  imageMinWidthPx: number | null;
  imageMinHeightPx: number | null;
  encryptedReviewNote: Parameters<typeof decryptReviewNote>[0]["envelope"] | null;
}

interface PortalData {
  requestId: string;
  status: string;
  expiresAt: string;
  passcodeRequired: boolean;
  firmPublicKeys?: {
    keyVersion: number;
    firmKeyFingerprint: string;
    mlkem768PkB64: string;
    x25519PkB64: string;
  };
  encryptedRequestMetadata?: EncryptedRequestMetadataEnvelope;
  items?: PortalItem[];
}

export default function ClientPortalPage() {
  const params = useParams<{ token: string }>();
  const token = params.token;

  const [portal, setPortal] = useState<PortalData | null>(null);
  const [meta, setMeta] = useState<RequestMetadataPlaintext | null>(null);
  const [passcode, setPasscode] = useState("");
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [passcodeError, setPasscodeError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [uploadStep, setUploadStep] = useState<0 | 1 | 2 | 3 | 4>(0);
  const [activeItemId, setActiveItemId] = useState<string | null>(null);
  const [itemErrors, setItemErrors] = useState<Record<string, string[]>>({});
  const [receipts, setReceipts] = useState<
    Record<string, SignedReceiptEnvelope>
  >({});

  const decryptMetaFromHash = useCallback(
    async (data: PortalData) => {
      if (!data.encryptedRequestMetadata) return;
      const hash = window.location.hash;
      const match = hash.match(/k=([A-Za-z0-9_-]+)/);
      if (!match || !match[1]) {
        setError("Missing #k= decryption key in URL fragment.");
        return;
      }
      try {
        const rmk = base64UrlToBytes(match[1]);
        const decrypted = await decryptRequestMetadataWithRmk({
          expectedRequestId: data.requestId,
          rmk,
          envelope: data.encryptedRequestMetadata,
        });
        setMeta(decrypted);

        const notes: Record<string, string> = {};
        for (const item of data.items ?? []) {
          if (!item.encryptedReviewNote) continue;
          try {
            const note = await decryptReviewNote({
              rmk,
              envelope: item.encryptedReviewNote,
              expectedRequestId: data.requestId,
              expectedItemId: item.id,
            });
            notes[item.id] = note.rejectionReason;
          } catch {
            // The note was written under an earlier link key.
          }
        }
        setReviewNotes(notes);
      } catch {
        setError("Invalid URL fragment key; unable to decrypt checklist.");
      }
    },
    []
  );

  const loadPortal = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/v1/portal/${token}`, {
        cache: "no-store",
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(apiError(data, "Portal link is invalid or expired."));
      }
      setPortal(data);
      await decryptMetaFromHash(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load portal.");
    } finally {
      setLoading(false);
    }
  }, [token, decryptMetaFromHash]);

  useEffect(() => {
    void loadPortal();
  }, [loadPortal]);

  const handlePasscodeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasscodeError(null);
    const res = await fetch(`/api/v1/portal/${token}/unlock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passcode }),
    });
    const data = await res.json();
    if (!res.ok) {
      setPasscodeError(apiError(data, "Invalid passcode."));
      return;
    }
    setPortal(data);
    await decryptMetaFromHash(data);
  };

  const handleFileSelect = async (item: PortalItem, file: File | null) => {
    if (!file || !portal?.firmPublicKeys) return;
    const firmKeys = portal.firmPublicKeys;
    setActiveItemId(item.id);
    setItemErrors((prev) => ({ ...prev, [item.id]: [] }));
    setUploadStep(1);

    const preflight = await runLocalPreFlightValidation(file, item);

    if (!preflight.valid) {
      setItemErrors((prev) => ({ ...prev, [item.id]: preflight.errors }));
      setUploadStep(0);
      return;
    }

    try {
      setUploadStep(2);
      const fileBytes = new Uint8Array(await file.arrayBuffer());
      const plaintextSha256 = sha256Hex(fileBytes);
      const commitmentSalt = randomCsprngBytes(32);
      const submissionId = generatePrefixedUlid("sub");

      const saltedPlaintextCommitment = computeSaltedPlaintextCommitment(
        plaintextSha256,
        commitmentSalt
      );

      setUploadStep(3);
      const recipient = {
        requestId: portal.requestId,
        itemId: item.id,
        submissionId,
        firmKeyFingerprint: firmKeys.firmKeyFingerprint,
        firmMlkem768Pk: base64ToBytes(firmKeys.mlkem768PkB64),
        firmX25519Pk: base64ToBytes(firmKeys.x25519PkB64),
      };
      const encrypted = await encryptFileEnvelope({
        plaintext: fileBytes,
        ...recipient,
      });
      const metadataJson = JSON.stringify(
        await encryptSubmissionMetadata({
          ...recipient,
          metadata: {
            originalFilename: file.name,
            mimeType: file.type || "application/octet-stream",
            plaintextSizeBytes: fileBytes.byteLength,
            plaintextSha256,
            commitmentSaltB64: bytesToBase64(commitmentSalt),
          },
        })
      );

      setUploadStep(4);
      const formData = new FormData();
      formData.append(
        "encryptedBlob",
        new Blob([encrypted.envelopeBytes], { type: "application/octet-stream" }),
        `${submissionId}.cipherintake.enc`
      );
      formData.append("submissionId", submissionId);
      formData.append("itemId", item.id);
      formData.append("metadataJson", metadataJson);
      formData.append(
        "metadataSha256",
        sha256Hex(new TextEncoder().encode(metadataJson))
      );
      formData.append("saltedPlaintextCommitment", saltedPlaintextCommitment);
      formData.append("ciphertextSha256", sha256Hex(encrypted.envelopeBytes));

      const res = await fetch(`/api/v1/portal/${token}/submissions`, {
        method: "POST",
        body: formData,
      });
      const text = await res.text();
      let data: { receipt?: SignedReceiptEnvelope; error?: unknown } = {};
      try {
        data = text ? (JSON.parse(text) as typeof data) : {};
      } catch {
        throw new Error(`Upload failed (${res.status}): ${text.slice(0, 140) || "Empty response"}`);
      }
      if (!res.ok) {
        throw new Error(apiError(data, `Upload failed (${res.status}).`));
      }

      if (data.receipt) {
        const localReceipt: SignedReceiptEnvelope = {
          ...data.receipt,
          clientLocalDisclosure: {
            note: "Keep this local disclosure private. Never upload to server.",
            items: [
              {
                itemId: item.id,
                submissionId,
                commitmentSaltB64: bytesToBase64(commitmentSalt),
                plaintextSha256,
              },
            ],
          },
        };
        setReceipts((prev) => ({ ...prev, [item.id]: localReceipt }));
      }
      await loadPortal();
    } catch (err) {
      setItemErrors((prev) => ({
        ...prev,
        [item.id]: [
          err instanceof Error ? err.message : "Encryption/upload failed.",
        ],
      }));
      setUploadStep(0);
    }
  };

  const downloadReceipt = (receipt: SignedReceiptEnvelope) => {
    const blob = new Blob([JSON.stringify(receipt, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${receipt.receiptId}.cipherintake-receipt.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#f8f9fa] text-xs text-[#5f6368]">
        Resolving zero-knowledge portal...
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#f8f9fa] px-4">
        <div className="max-w-md rounded-2xl border border-[#fad2cf] bg-white p-6 text-center text-sm text-[#c5221f]">
          {error}
        </div>
      </div>
    );
  }

  if (portal?.passcodeRequired && !meta) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#f8f9fa] px-4">
        <form
          onSubmit={handlePasscodeSubmit}
          className="w-full max-w-sm rounded-2xl border border-[#dadce0] bg-white p-6 shadow-2xl"
        >
          <div className="flex items-center gap-2 text-base font-semibold text-[#202124]">
            <Lock className="h-5 w-5 text-[#b06000]" />
            Passcode Required
          </div>
          <p className="mt-1 text-xs text-[#5f6368]">
            Enter the passcode provided by your firm to unlock this portal.
          </p>
          <input
            type="password"
            required
            value={passcode}
            onChange={(e) => setPasscode(e.target.value)}
            placeholder="Enter passcode"
            className="mt-4 w-full rounded-xl border border-[#dadce0] bg-white px-3.5 py-2.5 text-sm text-[#202124]"
          />
          {passcodeError && (
            <div className="mt-2 text-xs text-[#d93025]">{passcodeError}</div>
          )}
          <button
            type="submit"
            className="mt-4 w-full rounded-xl bg-[#1a73e8] py-2.5 text-sm font-semibold text-white hover:bg-[#1765cc] hover:shadow-md"
          >
            Unlock Portal
          </button>
        </form>
      </div>
    );
  }

  const readOnly =
    portal?.status === "COMPLETED" || portal?.status === "ARCHIVED";

  return (
    <div className="min-h-screen bg-[#f8f9fa] px-4 py-8 text-[#202124]">
      <div className="mx-auto max-w-3xl space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-lg font-bold text-[#202124]">
            <ShieldCheck className="h-5 w-5 text-[#1967d2]" />
            CipherIntake Client Portal
          </div>
          <PqcShieldBadge />
        </div>

        <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
          <div className="flex items-center justify-between gap-2">
            <h1 className="text-xl font-bold text-[#202124]">
              {meta?.requestTitle ?? "Document Request"}
            </h1>
            {portal && <StatusPill status={portal.status} />}
          </div>
          {meta?.clientDisplayName && (
            <p className="mt-1 text-xs text-[#5f6368]">
              Prepared for{" "}
              <span className="text-[#202124]">{meta.clientDisplayName}</span>
            </p>
          )}
          {meta?.welcomeNote && (
            <p className="mt-3 rounded-xl border border-[#dadce0] bg-white p-3 text-xs text-[#3c4043]">
              {meta.welcomeNote}
            </p>
          )}
        </div>

        <div className="space-y-4">
          {portal?.items?.map((item) => {
            const itemMeta = meta?.itemDefinitions?.find(
              (m) => m.itemId === item.id
            );
            const errs = itemErrors[item.id] ?? [];
            const receipt = receipts[item.id];

            return (
              <div
                key={item.id}
                className="rounded-2xl border border-[#dadce0] bg-white p-5"
              >
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-[#202124]">
                    {itemMeta?.label ?? item.id}
                  </h2>
                  <StatusPill status={item.status} />
                </div>
                {itemMeta?.instructions && (
                  <p className="mt-1 text-xs text-[#5f6368]">
                    {itemMeta.instructions}
                  </p>
                )}
                <div className="mt-2 font-mono text-[11px] text-[#5f6368]">
                  Accepted: {item.acceptedFormats.join(", ")} • Max{" "}
                  {item.maxFileSizeMb} MB
                </div>

                {reviewNotes[item.id] && item.status !== "APPROVED" && (
                  <div className="mt-3 rounded-xl border border-[#feefc3] bg-[#fef7e0] p-3 text-xs text-[#8a4b00]">
                    Your firm asked for changes: {reviewNotes[item.id]}
                  </div>
                )}

                {!readOnly && item.status !== "APPROVED" && (
                  <div className="mt-4">
                    <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-[#dadce0] bg-white px-4 py-2 text-xs font-medium text-[#202124] hover:bg-[#f1f3f4]">
                      <UploadCloud className="h-4 w-4 text-[#1967d2]" />
                      <span>Select & Encrypt File</span>
                      <input
                        type="file"
                        className="hidden"
                        onChange={(e) =>
                          handleFileSelect(item, e.target.files?.[0] ?? null)
                        }
                      />
                    </label>
                  </div>
                )}

                {activeItemId === item.id && uploadStep > 0 && (
                  <div className="mt-4">
                    <UploadPipelineStepper activeStep={uploadStep} />
                  </div>
                )}

                {errs.length > 0 && (
                  <div className="mt-3 rounded-xl border border-[#fad2cf] bg-[#fce8e6] p-3 text-xs text-[#c5221f]">
                    {errs.map((er, i) => (
                      <div key={i}>• {er}</div>
                    ))}
                  </div>
                )}

                {receipt && (
                  <div className="mt-4 flex items-center justify-between rounded-xl border border-[#d2e3fc] bg-[#e8f0fe] px-4 py-3 text-xs text-[#174ea6]">
                    <span className="flex items-center gap-2">
                      <CheckCircle2 className="h-4 w-4 text-[#1967d2]" />
                      PQC Receipt Signed ({receipt.receiptId})
                    </span>
                    <button
                      type="button"
                      onClick={() => downloadReceipt(receipt)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[#1a73e8] px-3 py-1.5 font-semibold text-white hover:bg-[#1765cc] hover:shadow-md"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download .cipherintake-receipt.json
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        <footer className="border-t border-[#dadce0] pt-4 text-center text-[11px] text-[#5f6368]">
          Your files are encrypted inside your browser before transmission.
          CipherIntake servers cannot read your documents.
        </footer>
      </div>
    </div>
  );
}
