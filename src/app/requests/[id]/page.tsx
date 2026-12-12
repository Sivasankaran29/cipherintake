"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import {
  Archive,
  CheckCircle2,
  Download,
  Lock,
  RotateCcw,
  Send,
  Trash2,
  XCircle,
} from "lucide-react";
import { apiError } from "@/lib/client/api";
import { FirmShell } from "@/components/FirmShell";
import { StatusPill } from "@/components/PqcBadges";
import { useVault } from "@/lib/client/vault-context";
import {
  base64ToBytes,
  bytesToBase64Url,
  decryptFileEnvelope,
  decryptRequestMetadataWithFirmKey,
  decryptSubmissionMetadata,
  encryptRequestMetadata,
  encryptReviewNote,
  randomCsprngBytes,
  sha256Hex,
  signRequestManifest,
  type EncryptedRequestMetadataEnvelope,
  type RequestMetadataPlaintext,
} from "@/lib/crypto";

interface SubmissionRecord {
  id: string;
  itemId: string;
  encryptedBytes: number;
  firmKeyFingerprint: string;
  encryptedItemMetadata:
    | Parameters<typeof decryptSubmissionMetadata>[0]["envelope"]
    | null;
}

interface RequestDetail {
  id: string;
  status: string;
  expiresAt: string;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  encryptedRequestMetadata?: EncryptedRequestMetadataEnvelope;
  items: Array<{
    id: string;
    sortOrder: number;
    status: string;
    required: boolean;
    allowMultipleFiles: boolean;
    acceptedFormats: Parameters<typeof signRequestManifest>[0]["items"][number]["acceptedFormats"];
    maxFileSizeMb: number;
    pdfMinPages: number | null;
    pdfMaxPages: number | null;
    imageMinWidthPx: number | null;
    imageMinHeightPx: number | null;
  }>;
  submissions: SubmissionRecord[];
}

function toDetail(data: {
  request: Omit<RequestDetail, "items" | "submissions">;
  items: RequestDetail["items"];
  submissions: RequestDetail["submissions"];
}): RequestDetail {
  return { ...data.request, items: data.items, submissions: data.submissions };
}

export default function RequestDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const requestId = params.id;
  const { vaultState, user, keyring, publicKeyVersions, setUnlockModalOpen } =
    useVault();
  const [newLink, setNewLink] = useState<string | null>(null);

  const [detail, setDetail] = useState<RequestDetail | null>(null);
  const [meta, setMeta] = useState<RequestMetadataPlaintext | null>(null);
  const [rmkBytes, setRmkBytes] = useState<Uint8Array<ArrayBuffer> | null>(
    null
  );
  const [loading, setLoading] = useState(true);
  const [reviewNote, setReviewNote] = useState("");
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/v1/requests/${requestId}`, {
        credentials: "include",
        cache: "no-store",
      });
      if (res.ok) {
        setDetail(toDetail(await res.json()));
      }
    } finally {
      setLoading(false);
    }
  }, [requestId]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`/api/v1/requests/${requestId}`, {
          credentials: "include",
          cache: "no-store",
        });
        if (res.ok && !cancelled) {
          setDetail(toDetail(await res.json()));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [requestId]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      if (
        vaultState !== "UNLOCKED" ||
        !keyring ||
        !detail?.encryptedRequestMetadata
      ) {
        if (!cancelled) {
          setMeta(null);
          setRmkBytes(null);
        }
        return;
      }
      const entry =
        keyring.entries.find(
          (e) =>
            e.firmKeyFingerprint ===
            detail.encryptedRequestMetadata!.firmKeyFingerprint
        ) ?? keyring.entries[0];
      if (!entry) return;
      try {
        const res = await decryptRequestMetadataWithFirmKey({
          envelope: detail.encryptedRequestMetadata,
          expectedRequestId: detail.id,
          skMlkem768: base64ToBytes(entry.skMlkem768B64),
          skX25519: base64ToBytes(entry.skX25519B64),
        });
        if (!cancelled) {
          setMeta(res.metadata);
          setRmkBytes(res.rmk);
        }
      } catch {
        if (!cancelled) setMeta(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [vaultState, keyring, detail]);

  const handleDecryptAndDownload = async (sub: SubmissionRecord) => {
    if (!keyring) {
      setUnlockModalOpen(true);
      return;
    }
    setActionMsg("Downloading & decrypting .cipherintake.enc in browser...");
    try {
      const res = await fetch(
        `/api/v1/requests/${requestId}/submissions/${sub.id}/blob`,
        { credentials: "include" }
      );
      if (!res.ok) throw new Error("Failed to fetch encrypted blob.");
      const encBytes = new Uint8Array(await res.arrayBuffer());
      const entry = keyring.entries.find(
        (k) => k.firmKeyFingerprint === sub.firmKeyFingerprint
      );
      if (!entry) throw new Error("No keypair in unlocked keyring.");
      const { plaintext } = await decryptFileEnvelope({
        envelopeBytes: encBytes,
        expectedRequestId: requestId,
        expectedItemId: sub.itemId,
        expectedSubmissionId: sub.id,
        skMlkem768: base64ToBytes(entry.skMlkem768B64),
        skX25519: base64ToBytes(entry.skX25519B64),
      });
      const fileName = sub.encryptedItemMetadata
        ? (
            await decryptSubmissionMetadata({
              envelope: sub.encryptedItemMetadata,
              expectedRequestId: requestId,
              expectedItemId: sub.itemId,
              expectedSubmissionId: sub.id,
              skMlkem768: base64ToBytes(entry.skMlkem768B64),
              skX25519: base64ToBytes(entry.skX25519B64),
            })
          ).originalFilename
        : `${sub.id}.bin`;
      const blob = new Blob([plaintext], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      a.click();
      URL.revokeObjectURL(url);
      setActionMsg(`Decrypted ${fileName} locally.`);
    } catch (err) {
      setActionMsg(
        err instanceof Error ? err.message : "Decryption failed."
      );
    }
  };

  const handleReview = async (
    itemId: string,
    decision: "APPROVED" | "REJECTED" | "REVISION_REQUESTED"
  ) => {
    if (!keyring || !rmkBytes) {
      setUnlockModalOpen(true);
      return;
    }
    let encryptedReviewNote = undefined;
    if (decision !== "APPROVED") {
      if (reviewNote.trim().length < 10) {
        setActionMsg("Please enter a review note (min 10 chars) before rejecting.");
        return;
      }
      const latestSub = detail?.submissions
        .filter((s) => s.itemId === itemId)
        .at(-1);
      if (!latestSub) {
        setActionMsg("Nothing has been uploaded for this item yet.");
        return;
      }
      encryptedReviewNote = await encryptReviewNote({
        rmk: rmkBytes,
        requestId,
        itemId,
        submissionId: latestSub.id,
        note: {
          rejectionReason: reviewNote.trim(),
          rejectedAt: new Date().toISOString(),
        },
      });
    }

    const res = await fetch(
      `/api/v1/requests/${requestId}/items/${itemId}/review`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ decision, encryptedReviewNote }),
      }
    );
    if (res.ok) {
      setReviewNote("");
      setActionMsg(`Item marked ${decision}.`);
      await loadDetail();
    } else {
      setActionMsg(apiError(await res.json(), "Review failed."));
    }
  };

  const handleAction = async (endpoint: string, done: string) => {
    const res = await fetch(`/api/v1/requests/${requestId}/${endpoint}`, {
      method: "POST",
      credentials: "include",
    });
    if (res.ok) {
      setActionMsg(done);
      await loadDetail();
    } else {
      setActionMsg(apiError(await res.json(), "Action failed."));
    }
  };

  const handleRotateLink = async () => {
    const entry = keyring?.entries.find(
      (k) => k.firmKeyFingerprint === detail?.firmKeyFingerprint
    );
    const publicKeys = publicKeyVersions.find(
      (k) => k.firmKeyFingerprint === detail?.firmKeyFingerprint
    );
    if (!detail || !user || !entry || !publicKeys || !meta || !rmkBytes) {
      setUnlockModalOpen(true);
      return;
    }
    // Same metadata key so earlier review notes stay readable; new access token.
    const capabilityToken = bytesToBase64Url(randomCsprngBytes(32));
    const capabilityTokenHash = sha256Hex(
      new TextEncoder().encode(capabilityToken)
    );
    const { envelope } = await encryptRequestMetadata({
      requestId: detail.id,
      rmk: rmkBytes,
      firmKeyFingerprint: detail.firmKeyFingerprint,
      firmMlkem768Pk: base64ToBytes(publicKeys.mlkem768PkB64),
      firmX25519Pk: base64ToBytes(publicKeys.x25519PkB64),
      metadata: { ...meta, capabilityToken },
    });
    const manifest = signRequestManifest({
      requestId: detail.id,
      firmId: user.firmId,
      firmKeyVersion: detail.firmKeyVersion,
      firmKeyFingerprint: detail.firmKeyFingerprint,
      capabilityTokenHash,
      expiresAt: detail.expiresAt,
      items: detail.items.map((it) => ({ ...it, itemId: it.id })),
      skMldsa65: base64ToBytes(entry.skMldsa65B64),
      skEd25519: base64ToBytes(entry.skEd25519B64),
    });
    const res = await fetch(`/api/v1/requests/${requestId}/rotate-link`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({
        newCapabilityTokenHash: capabilityTokenHash,
        newEncryptedRequestMetadata: envelope,
        newManifestSignature: manifest,
      }),
    });
    if (!res.ok) {
      setActionMsg(apiError(await res.json(), "Could not rotate the link."));
      return;
    }
    setNewLink(
      `${window.location.origin}/portal/${capabilityToken}#k=${bytesToBase64Url(rmkBytes)}`
    );
    setActionMsg("Old link disabled. Send your client the new link below.");
    await loadDetail();
  };

  const handlePurge = async () => {
    const phrase = window.prompt(
      "Type PURGE REQUEST to irreversibly destroy all ciphertexts and wrapped DEKs:"
    );
    if (phrase !== "PURGE REQUEST") return;
    const res = await fetch(`/api/v1/requests/${requestId}/purge`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ confirmationPhrase: phrase }),
    });
    if (res.ok) {
      router.push("/dashboard");
    } else {
      setActionMsg(apiError(await res.json(), "Purge failed."));
    }
  };

  if (loading) {
    return (
      <FirmShell>
        <div className="text-xs text-slate-400">Loading request...</div>
      </FirmShell>
    );
  }

  if (!detail) {
    return (
      <FirmShell>
        <div className="text-sm text-rose-400">Request not found.</div>
      </FirmShell>
    );
  }

  return (
    <FirmShell>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold text-white">
              {meta ? meta.requestTitle : "[Encrypted Request]"}
            </h1>
            <StatusPill status={detail.status} />
          </div>
          <p className="mt-1 font-mono text-xs text-slate-400">
            {detail.id} •{" "}
            {meta ? `Client: ${meta.clientDisplayName}` : "Unlock Vault to view PII"}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() =>
              handleAction(
                "reminders/trigger",
                "Reminder recorded. Email delivery is not connected yet."
              )
            }
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Send className="h-3.5 w-3.5 text-cyan-400" />
            Send Reminder
          </button>
          <button
            type="button"
            onClick={handleRotateLink}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5 text-amber-400" />
            Rotate Link
          </button>
          <button
            type="button"
            onClick={() => handleAction("archive", "Request archived.")}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            <Archive className="h-3.5 w-3.5 text-slate-400" />
            Archive
          </button>
          <button
            type="button"
            onClick={() => handleAction("complete", "Request completed.")}
            className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-300 hover:bg-emerald-500/20"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            Complete
          </button>
          <button
            type="button"
            onClick={handlePurge}
            className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-500/20"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Secure Purge
          </button>
        </div>
      </div>

      {vaultState !== "UNLOCKED" && (
        <div className="mt-4 flex items-center justify-between rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <span className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-amber-400" />
            Vault is locked. Unlock to decrypt filenames, client details, and
            uploaded files.
          </span>
          <button
            type="button"
            onClick={() => setUnlockModalOpen(true)}
            className="rounded-lg bg-amber-500 px-3 py-1 font-semibold text-slate-950"
          >
            Unlock Vault
          </button>
        </div>
      )}

      {actionMsg && (
        <div className="mt-4 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-4 py-2.5 text-xs text-cyan-200">
          {actionMsg}
        </div>
      )}

      {newLink && (
        <input
          type="text"
          readOnly
          aria-label="New client portal link"
          value={newLink}
          className="mt-3 w-full rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 font-mono text-xs text-emerald-300"
        />
      )}

      <div className="mt-6 space-y-4">
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <label className="block text-xs font-medium text-slate-300">
            Encrypted Review Note (Required for Reject / Revision Request)
          </label>
          <input
            type="text"
            value={reviewNote}
            onChange={(e) => setReviewNote(e.target.value)}
            placeholder="e.g. Page 2 of tax return is cropped; please re-upload full PDF."
            className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs text-white"
          />
        </div>

        {detail.items.map((item) => {
          const itemMeta = meta?.itemDefinitions?.find(
            (m) => m.itemId === item.id
          );
          const subs = detail.submissions.filter((s) => s.itemId === item.id);

          return (
            <div
              key={item.id}
              className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-sm font-semibold text-white">
                      {itemMeta ? itemMeta.label : item.id}
                    </h2>
                    <StatusPill status={item.status} />
                  </div>
                  {itemMeta?.instructions && (
                    <p className="mt-1 text-xs text-slate-400">
                      {itemMeta.instructions}
                    </p>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleReview(item.id, "APPROVED")}
                    className="inline-flex items-center gap-1 rounded-lg bg-emerald-600/90 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Approve
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      handleReview(item.id, "REVISION_REQUESTED")
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    Request Revision
                  </button>
                </div>
              </div>

              {subs.length > 0 && (
                <div className="mt-4 space-y-2 border-t border-slate-800/80 pt-3">
                  {subs.map((sub) => (
                    <div
                      key={sub.id}
                      className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/60 px-3.5 py-2.5 text-xs"
                    >
                      <div>
                        <span className="font-mono text-slate-300">
                          {sub.id}
                        </span>
                        <span className="ml-2 text-slate-500">
                          ({(sub.encryptedBytes / 1024).toFixed(1)} KB
                          ciphertext)
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleDecryptAndDownload(sub)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1 text-xs font-medium text-emerald-300 hover:bg-slate-700"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Decrypt & Download
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </FirmShell>
  );
}
