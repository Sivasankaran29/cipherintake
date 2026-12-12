"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  FilePlus2,
  FolderKanban,
  Lock,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { FirmShell } from "@/components/FirmShell";
import { StatusPill } from "@/components/PqcBadges";
import { useVault } from "@/lib/client/vault-context";
import {
  base64ToBytes,
  decryptRequestMetadataWithFirmKey,
  type EncryptedRequestMetadataEnvelope,
  type RequestMetadataPlaintext,
} from "@/lib/crypto";

interface RequestRow {
  id: string;
  status: string;
  expiresAt: string;
  createdAt: string;
  itemCount?: number;
  completedItemCount?: number;
  encryptedRequestMetadata?: EncryptedRequestMetadataEnvelope;
}

const STATUS_FILTERS = [
  "ALL",
  "ACTIVE",
  "PARTIAL_SUBMISSION",
  "REVISION_REQUESTED",
  "COMPLETED",
  "EXPIRED",
  "REVOKED",
  "ARCHIVED",
  "PURGED",
];

export default function DashboardPage() {
  const { vaultState, keyring, setUnlockModalOpen } = useVault();
  const [requests, setRequests] = useState<RequestRow[]>([]);
  const [decryptedMeta, setDecryptedMeta] = useState<
    Record<string, RequestMetadataPlaintext>
  >({});
  const [filter, setFilter] = useState("ALL");
  const [loading, setLoading] = useState(true);

  const loadRequests = async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/v1/requests?limit=100", {
        credentials: "include",
        cache: "no-store",
      });
      if (res.ok) {
        const data = await res.json();
        setRequests(data.items ?? []);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/v1/requests?limit=100", {
          credentials: "include",
          cache: "no-store",
        });
        if (res.ok && !cancelled) {
          const data = await res.json();
          setRequests(data.items ?? []);
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      if (vaultState !== "UNLOCKED" || !keyring) {
        if (!cancelled) setDecryptedMeta({});
        return;
      }
      const next: Record<string, RequestMetadataPlaintext> = {};
      for (const req of requests) {
        if (!req.encryptedRequestMetadata) continue;
        const entry =
          keyring.entries.find(
            (e) =>
              e.firmKeyFingerprint ===
              req.encryptedRequestMetadata!.firmKeyFingerprint
          ) ?? keyring.entries[0];
        if (!entry) continue;
        try {
          const { metadata } = await decryptRequestMetadataWithFirmKey({
            envelope: req.encryptedRequestMetadata,
            expectedRequestId: req.id,
            skMlkem768: base64ToBytes(entry.skMlkem768B64),
            skX25519: base64ToBytes(entry.skX25519B64),
          });
          next[req.id] = metadata;
        } catch {
          // Skip if key version not in keyring or purged
        }
      }
      if (!cancelled) setDecryptedMeta(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [vaultState, keyring, requests]);

  const filtered =
    filter === "ALL"
      ? requests
      : requests.filter((r) => r.status === filter);

  const kpis = {
    total: requests.length,
    active: requests.filter((r) =>
      ["ACTIVE", "PARTIAL_SUBMISSION", "REVISION_REQUESTED"].includes(r.status)
    ).length,
    completed: requests.filter((r) => r.status === "COMPLETED").length,
  };

  return (
    <FirmShell>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Compliance Intake</h1>
          <p className="text-xs text-slate-400">
            Zero-knowledge client document requests. Metadata decrypts only in
            your unlocked browser vault.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            href="/templates"
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <FolderKanban className="h-4 w-4 text-slate-400" />
            Templates
          </Link>
          <Link
            href="/requests/new"
            className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            <FilePlus2 className="h-4 w-4" />
            New Request
          </Link>
        </div>
      </div>

      {vaultState === "LOCKED" && (
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-amber-400" />
            <span>
              Vault is locked. Request titles and client names are redacted
              until you unlock your PQC keys.
            </span>
          </div>
          <button
            type="button"
            onClick={() => setUnlockModalOpen(true)}
            className="rounded-lg bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400"
          >
            Unlock Vault
          </button>
        </div>
      )}

      <div className="mt-6 grid gap-4 sm:grid-cols-3">
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <div className="text-xs text-slate-400">Total Requests</div>
          <div className="mt-1 text-2xl font-bold text-white">{kpis.total}</div>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <div className="text-xs text-slate-400">In Progress / Review</div>
          <div className="mt-1 text-2xl font-bold text-cyan-400">
            {kpis.active}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <div className="text-xs text-slate-400">Completed</div>
          <div className="mt-1 text-2xl font-bold text-emerald-400">
            {kpis.completed}
          </div>
        </div>
      </div>

      <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {STATUS_FILTERS.map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setFilter(st)}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition ${
                filter === st
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200"
              }`}
            >
              {st.replace(/_/g, " ")}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={loadRequests}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      <div className="mt-4 overflow-hidden rounded-2xl border border-slate-800 bg-[#0f1624]">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Request / Client</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium">Expires</th>
              <th className="px-4 py-3 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loading ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-400">
                  Loading encrypted requests...
                </td>
              </tr>
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-400">
                  No requests match this filter.{" "}
                  <Link
                    href="/requests/new"
                    className="text-emerald-400 hover:underline"
                  >
                    Create your first request
                  </Link>
                  .
                </td>
              </tr>
            ) : (
              filtered.map((req) => {
                const meta = decryptedMeta[req.id];
                return (
                  <tr
                    key={req.id}
                    className="transition hover:bg-slate-900/40"
                  >
                    <td className="px-4 py-3.5">
                      {req.status === "PURGED" ? (
                        <span className="font-mono text-slate-500">
                          [Cryptographically Purged] ({req.id})
                        </span>
                      ) : meta ? (
                        <div>
                          <div className="font-semibold text-white">
                            {meta.requestTitle}
                          </div>
                          <div className="text-[11px] text-slate-400">
                            {meta.clientDisplayName} •{" "}
                            <span className="font-mono">{req.id}</span>
                          </div>
                        </div>
                      ) : (
                        <div>
                          <div className="flex items-center gap-1.5 text-amber-300/90">
                            <Lock className="h-3 w-3" />
                            <span>[Encrypted — Unlock Vault to Decrypt]</span>
                          </div>
                          <div className="font-mono text-[11px] text-slate-500">
                            {req.id}
                          </div>
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      <StatusPill status={req.status} />
                    </td>
                    <td className="px-4 py-3.5 text-slate-400">
                      {new Date(req.expiresAt).toLocaleDateString()}
                    </td>
                    <td className="px-4 py-3.5 text-right">
                      <Link
                        href={`/requests/${req.id}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                      >
                        <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                        Inspect
                      </Link>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </FirmShell>
  );
}
