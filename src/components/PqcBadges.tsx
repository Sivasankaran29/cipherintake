"use client";

import React from "react";
import { CheckCircle2, Loader2, Shield } from "lucide-react";

export function PqcShieldBadge({ compact = false }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300">
      <Shield className="h-3.5 w-3.5 text-emerald-400" />
      {compact
        ? "ML-KEM-768 + AES-256-GCM"
        : "Client-Side Encrypted • ML-KEM-768 + AES-256-GCM"}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const styles: Record<string, string> = {
    ACTIVE: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
    PARTIAL_SUBMISSION: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    PENDING_REVIEW: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    REVISION_REQUESTED: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    COMPLETED: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    APPROVED: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    REJECTED: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    EXPIRED: "border-slate-600 bg-slate-800 text-slate-300",
    REVOKED: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    ARCHIVED: "border-slate-700 bg-slate-800/80 text-slate-400",
    PURGED: "border-slate-800 bg-slate-900 text-slate-500",
    PENDING_UPLOAD: "border-slate-700 bg-slate-800/80 text-slate-300",
    SUBMITTED: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
  };

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${
        styles[status] ?? "border-slate-700 bg-slate-800 text-slate-300"
      }`}
    >
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function UploadPipelineStepper({
  activeStep,
}: {
  activeStep: 0 | 1 | 2 | 3 | 4;
}) {
  const steps = [
    "1. Local Pre-Flight Check",
    "2. Ephemeral AES-256-GCM Key",
    "3. Hybrid PQC Wrap (ML-KEM-768 + X25519)",
    "4. Upload Ciphertext & Sign PQC Receipt",
  ];

  return (
    <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      {steps.map((label, idx) => {
        const stepNum = idx + 1;
        const done = activeStep > stepNum || activeStep === 4;
        const current = activeStep === stepNum && activeStep < 4;
        return (
          <div key={label} className="flex items-center gap-2.5 text-xs">
            {done ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            ) : current ? (
              <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
            ) : (
              <span className="h-4 w-4 shrink-0 rounded-full border border-slate-700 bg-slate-800" />
            )}
            <span
              className={
                done
                  ? "text-emerald-300"
                  : current
                    ? "font-medium text-cyan-300"
                    : "text-slate-500"
              }
            >
              {label}
            </span>
          </div>
        );
      })}
    </div>
  );
}
