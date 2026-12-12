"use client";

import React, { use, useEffect, useState } from "react";
import { Printer, ShieldCheck } from "lucide-react";

interface Verification {
  receiptId: string;
  stage: string;
  issuedAt: string;
  countersignedAt: string | null;
  auditSequence: number;
  auditEntryHash: string;
  requestStatus: string;
  purgedAt: string | null;
  firmCountersignature: unknown;
}

/** Zero-PII compliance certificate; use the browser's "Save as PDF" in the print dialog. */
export default function CertificatePage({
  params,
}: {
  params: Promise<{ receiptId: string }>;
}) {
  const { receiptId } = use(params);
  const [data, setData] = useState<Verification | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch(`/api/v1/verify/${encodeURIComponent(receiptId)}`, { cache: "no-store" })
      .then(async (r) => (r.ok ? setData(await r.json()) : setError("Receipt not found.")))
      .catch(() => setError("Could not load receipt."));
  }, [receiptId]);

  const fmt = (iso: string | null) => (iso ? new Date(iso).toUTCString() : "—");
  const rows: [string, string][] = data
    ? [
        ["Receipt ID", data.receiptId],
        ["Attestation stage", data.stage],
        ["Issued (UTC)", fmt(data.issuedAt)],
        ["Firm countersigned (UTC)", fmt(data.countersignedAt)],
        ["Request status", data.requestStatus],
        ["Audit log sequence", String(data.auditSequence)],
        ["Audit entry hash (SHA-256)", data.auditEntryHash],
        ["Data purged", data.purgedAt ? fmt(data.purgedAt) : "No"],
      ]
    : [];

  return (
    <main className="mx-auto max-w-3xl bg-white p-10 text-slate-900 print:p-0">
      <style>{`@media print { body { background: #fff !important; } .no-print { display: none !important; } }`}</style>
      <div className="no-print mb-6 flex justify-end">
        <button
          type="button"
          onClick={() => window.print()}
          className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-700"
        >
          <Printer className="h-4 w-4" /> Print / Save as PDF
        </button>
      </div>
      <header className="flex items-center gap-3 border-b-2 border-slate-900 pb-4">
        <ShieldCheck className="h-8 w-8 text-emerald-700" />
        <div>
          <h1 className="text-2xl font-bold">Compliance Receipt Certificate</h1>
          <p className="text-xs text-slate-600">
            CipherIntake · hybrid ML-DSA-65 + Ed25519 signed · zero personal data
          </p>
        </div>
      </header>
      {error && <p className="mt-8 text-rose-700">{error}</p>}
      {data && (
        <>
          <table className="mt-6 w-full text-sm">
            <tbody>
              {rows.map(([k, v]) => (
                <tr key={k} className="border-b border-slate-200 align-top">
                  <th className="w-56 py-2 pr-4 text-left font-medium text-slate-600">{k}</th>
                  <td className="break-all py-2 font-mono text-xs">{v}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-8 text-xs leading-relaxed text-slate-600">
            This certificate summarises a tamper-evident intake receipt. The document contents,
            client identity and request details are end-to-end encrypted and never visible to the
            server. To verify the signatures independently, upload the original
            .cipherintake-receipt.json at <span className="font-mono">/verify</span>. Generated{" "}
            {new Date().toUTCString()}.
          </p>
        </>
      )}
    </main>
  );
}
