"use client";

import React, { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  CheckCircle2,
  Copy,
  Lock,
  Plus,
  QrCode,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { FirmShell } from "@/components/FirmShell";
import { apiError } from "@/lib/client/api";
import { useVault } from "@/lib/client/vault-context";
import { generateLocalQrSvg } from "@/lib/client/qr";
import type { AcceptedFormat } from "@/lib/client/preflight";
import {
  base64ToBytes,
  bytesToBase64Url,
  encryptRequestMetadata,
  generatePrefixedUlid,
  randomCsprngBytes,
  sha256Hex,
  signRequestManifest,
} from "@/lib/crypto";

interface ChecklistDraftItem {
  itemId: string;
  label: string;
  instructions: string;
  required: boolean;
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
  allowMultipleFiles?: boolean;
  pdfMinPages?: number | null;
  pdfMaxPages?: number | null;
  imageMinWidthPx?: number | null;
  imageMinHeightPx?: number | null;
}

function NewRequestForm() {
  const searchParams = useSearchParams();
  const templateId = searchParams.get("templateId");
  const { vaultState, user, keyring, activePublicKey, setUnlockModalOpen } = useVault();

  const [requestTitle, setRequestTitle] = useState("");
  const [clientName, setClientName] = useState("");
  const [clientReference, setClientReference] = useState("");
  const [customMessage, setCustomMessage] = useState("");
  const [expiresInDays, setExpiresInDays] = useState(14);
  const [reminderCadence, setReminderCadence] = useState("GENTLE_3D");
  const [passcodeEnabled, setPasscodeEnabled] = useState(false);
  const [passcode, setPasscode] = useState("");

  const [items, setItems] = useState<ChecklistDraftItem[]>([
    {
      itemId: generatePrefixedUlid("itm"),
      label: "Government Photo ID",
      instructions: "Upload a clear front/back scan or PDF.",
      required: true,
      acceptedFormats: ["PDF", "PNG", "JPEG"],
      maxFileSizeMb: 25,
    },
  ]);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [portalUrl, setPortalUrl] = useState<string | null>(null);
  const [qrSvg, setQrSvg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!templateId) return;
    (async () => {
      const res = await fetch("/api/v1/templates", { credentials: "include" });
      if (!res.ok) return;
      const data = await res.json();
      const tpl = [
        ...(data.systemTemplates ?? []),
        ...(data.customTemplates ?? []),
      ].find(
        (t: { id: string }) => t.id === templateId
      );
      if (tpl) {
        setRequestTitle(tpl.name);
        setItems(
          tpl.items.map(
            (it: Omit<ChecklistDraftItem, "itemId">) => ({
              ...it,
              itemId: generatePrefixedUlid("itm"),
              label: it.label,
              instructions: it.instructions ?? "",
              required: it.required ?? true,
              acceptedFormats: it.acceptedFormats ?? ["PDF"],
              maxFileSizeMb: it.maxFileSizeMb ?? 25,
            })
          )
        );
      }
    })();
  }, [templateId]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (vaultState !== "UNLOCKED" || !user || !keyring || !activePublicKey) {
      setUnlockModalOpen(true);
      return;
    }

    setSubmitting(true);
    try {
      const requestId = generatePrefixedUlid("req");
      const capabilityToken = bytesToBase64Url(randomCsprngBytes(32));
      const rmk = randomCsprngBytes(32);

      const { envelope: encryptedRequestMetadata } =
        await encryptRequestMetadata({
          requestId,
          rmk,
          firmKeyFingerprint: activePublicKey.firmKeyFingerprint,
          firmMlkem768Pk: base64ToBytes(activePublicKey.mlkem768PkB64),
          firmX25519Pk: base64ToBytes(activePublicKey.x25519PkB64),
          metadata: {
            requestTitle,
            clientDisplayName: clientName,
            internalCaseRef: clientReference || undefined,
            welcomeNote: customMessage || undefined,
            capabilityToken,
            itemDefinitions: items.map((it) => ({
              itemId: it.itemId,
              label: it.label,
              instructions: it.instructions,
              required: it.required,
              allowMultipleFiles: it.allowMultipleFiles ?? false,
              acceptedFormats: it.acceptedFormats,
              maxFileSizeMb: it.maxFileSizeMb,
            })),
          },
        });

      const expiresAt = new Date(
        Date.now() + expiresInDays * 24 * 60 * 60 * 1000
      ).toISOString();

      const signingKey = keyring.entries.find(
        (k) => k.firmKeyFingerprint === activePublicKey.firmKeyFingerprint
      );
      if (!signingKey) {
        throw new Error("Your vault does not hold the active firm signing key.");
      }

      const ruleItems = items.map((it, idx) => ({
        itemId: it.itemId,
        sortOrder: idx,
        required: it.required,
        allowMultipleFiles: it.allowMultipleFiles ?? false,
        acceptedFormats: it.acceptedFormats,
        maxFileSizeMb: it.maxFileSizeMb,
        pdfMinPages: it.pdfMinPages ?? null,
        pdfMaxPages: it.pdfMaxPages ?? null,
        imageMinWidthPx: it.imageMinWidthPx ?? null,
        imageMinHeightPx: it.imageMinHeightPx ?? null,
      }));
      const capabilityTokenHash = sha256Hex(
        new TextEncoder().encode(capabilityToken)
      );
      const requestManifestSignature = signRequestManifest({
        requestId,
        firmId: user.firmId,
        firmKeyVersion: activePublicKey.keyVersion,
        firmKeyFingerprint: activePublicKey.firmKeyFingerprint,
        capabilityTokenHash,
        expiresAt,
        items: ruleItems,
        skMldsa65: base64ToBytes(signingKey.skMldsa65B64),
        skEd25519: base64ToBytes(signingKey.skEd25519B64),
      });

      const res = await fetch("/api/v1/requests", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({
          requestId,
          firmKeyVersion: activePublicKey.keyVersion,
          firmKeyFingerprint: activePublicKey.firmKeyFingerprint,
          capabilityTokenHash,
          expiresAt,
          reminderCadence,
          passcodeRequired: passcodeEnabled,
          passcode: passcodeEnabled ? passcode : undefined,
          encryptedRequestMetadata,
          requestManifestSignature,
          items: ruleItems,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(apiError(data, "Failed to create request."));
      }

      const origin =
        typeof window !== "undefined" ? window.location.origin : "";
      const fullUrl = `${origin}/portal/${capabilityToken}#k=${bytesToBase64Url(
        rmk
      )}`;
      setPortalUrl(fullUrl);
      const svg = await generateLocalQrSvg(fullUrl);
      setQrSvg(svg);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create request.");
    } finally {
      setSubmitting(false);
    }
  };

  if (portalUrl) {
    return (
      <div className="mx-auto max-w-2xl rounded-2xl border border-emerald-500/30 bg-[#0f1624] p-8">
        <div className="flex items-center gap-3">
          <CheckCircle2 className="h-7 w-7 text-emerald-400" />
          <div>
            <h1 className="text-xl font-bold text-white">
              Zero-Knowledge Portal Link Ready
            </h1>
            <p className="text-xs text-slate-400">
              The <code className="text-emerald-300">#k=...</code> fragment key
              is never sent to CipherIntake servers.
            </p>
          </div>
        </div>

        <div className="mt-6 rounded-xl border border-slate-800 bg-slate-950 p-4">
          <div className="text-[11px] font-medium text-slate-400">
            Shareable Client Capability URL
          </div>
          <div className="mt-1.5 flex items-center gap-2">
            <input
              type="text"
              readOnly
              value={portalUrl}
              className="w-full rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 font-mono text-xs text-emerald-300"
            />
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(portalUrl);
                setCopied(true);
              }}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              <Copy className="h-3.5 w-3.5" />
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
        </div>

        {qrSvg && (
          <div className="mt-6 flex flex-col items-center rounded-xl border border-slate-800 bg-slate-900/50 p-6">
            <div className="mb-3 flex items-center gap-1.5 text-xs font-medium text-slate-300">
              <QrCode className="h-4 w-4 text-cyan-400" />
              Local-Only QR Code (Zero External Network Calls)
            </div>
            <div
              className="overflow-hidden rounded-xl bg-white p-2"
              dangerouslySetInnerHTML={{ __html: qrSvg }}
            />
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-3xl">
      <h1 className="text-2xl font-bold text-white">
        New Zero-Knowledge Document Request
      </h1>
      <p className="mt-1 text-xs text-slate-400">
        Client name, title, and item labels are encrypted in-browser with{" "}
        <span className="text-slate-200">AES-256-GCM + ML-KEM-768</span>.
      </p>

      {vaultState !== "UNLOCKED" && (
        <div className="mt-4 flex items-center justify-between rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <span className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-amber-400" />
            Unlock your PQC Vault to sign and encrypt this request.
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

      <form
        onSubmit={handleSubmit}
        className="mt-6 space-y-6 rounded-2xl border border-slate-800 bg-[#0f1624] p-6"
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Request Title (Encrypted)
            </label>
            <input
              type="text"
              required
              value={requestTitle}
              onChange={(e) => setRequestTitle(e.target.value)}
              placeholder="2026 Tax Return Intake"
              className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Client Name (Encrypted)
            </label>
            <input
              type="text"
              required
              value={clientName}
              onChange={(e) => setClientName(e.target.value)}
              placeholder="Acme Holdings LLC"
              className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Client Reference / Matter ID (Encrypted)
            </label>
            <input
              type="text"
              value={clientReference}
              onChange={(e) => setClientReference(e.target.value)}
              placeholder="MAT-2026-041"
              className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Link Expiry (Days)
            </label>
            <input
              type="number"
              min={1}
              max={90}
              value={expiresInDays}
              onChange={(e) => setExpiresInDays(Number(e.target.value))}
              className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-white"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300">
            Custom Client Instructions (Encrypted)
          </label>
          <textarea
            rows={2}
            value={customMessage}
            onChange={(e) => setCustomMessage(e.target.value)}
            placeholder="Please upload clear PDFs or high-resolution scans."
            className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-white"
          />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Reminder Cadence
            </label>
            <select
              value={reminderCadence}
              onChange={(e) => setReminderCadence(e.target.value)}
              className="mt-1 w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
            >
              <option value="OFF">Off</option>
              <option value="GENTLE_3D">Gentle (Every 3 Days)</option>
              <option value="STANDARD_2D">Standard (Every 2 Days)</option>
              <option value="URGENT_24H">Urgent (Every 24 Hours)</option>
              <option value="EXPIRY_MINUS_24H">24h Before Expiry</option>
            </select>
          </div>
          <div>
            <label className="flex items-center gap-2 text-xs font-medium text-slate-300">
              <input
                type="checkbox"
                checked={passcodeEnabled}
                onChange={(e) => setPasscodeEnabled(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900"
              />
              Require Portal Passcode (Argon2id)
            </label>
            {passcodeEnabled && (
              <input
                type="text"
                required
                minLength={6}
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder="6+ char passcode"
                className="mt-2 w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-white"
              />
            )}
          </div>
        </div>

        <div className="space-y-3 border-t border-slate-800 pt-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200">
              Checklist Items ({items.length})
            </span>
            <button
              type="button"
              onClick={() =>
                setItems([
                  ...items,
                  {
                    itemId: generatePrefixedUlid("itm"),
                    label: "",
                    instructions: "",
                    required: true,
                    acceptedFormats: ["PDF"],
                    maxFileSizeMb: 25,
                  },
                ])
              }
              className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:underline"
            >
              <Plus className="h-3.5 w-3.5" /> Add Item
            </button>
          </div>

          {items.map((it, idx) => (
            <div
              key={it.itemId}
              className="flex items-start gap-2 rounded-xl border border-slate-800 bg-slate-900/60 p-3"
            >
              <div className="flex-1 space-y-2">
                <input
                  type="text"
                  required
                  value={it.label}
                  onChange={(e) => {
                    const next = [...items];
                    next[idx]!.label = e.target.value;
                    setItems(next);
                  }}
                  placeholder="Document label"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                />
                <input
                  type="text"
                  value={it.instructions}
                  onChange={(e) => {
                    const next = [...items];
                    next[idx]!.instructions = e.target.value;
                    setItems(next);
                  }}
                  placeholder="Instructions"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
                />
              </div>
              {items.length > 1 && (
                <button
                  type="button"
                  onClick={() => setItems(items.filter((_, i) => i !== idx))}
                  className="p-1.5 text-slate-400 hover:text-rose-400"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              )}
            </div>
          ))}
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={submitting}
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 py-3 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
        >
          <ShieldCheck className="h-4 w-4" />
          {submitting
            ? "Encrypting & Creating Request..."
            : "Encrypt & Generate Portal Link"}
        </button>
      </form>
    </div>
  );
}

export default function NewRequestPage() {
  return (
    <FirmShell>
      <Suspense fallback={<div className="text-xs text-slate-400">Loading...</div>}>
        <NewRequestForm />
      </Suspense>
    </FirmShell>
  );
}
