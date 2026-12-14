"use client";

import React from "react";
import { CheckCircle2, Loader2, Shield } from "lucide-react";

export function PqcShieldBadge({ compact = false }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-[#d2e3fc] bg-[#e8f0fe] px-2.5 py-1 text-xs font-medium text-[#1967d2]">
      <Shield className="h-3.5 w-3.5 text-[#1967d2]" />
      {compact
        ? "ML-KEM-768 + AES-256-GCM"
        : "Client-Side Encrypted • ML-KEM-768 + AES-256-GCM"}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const styles: Record<string, string> = {
    ACTIVE: "border-[#ceead6] bg-[#e6f4ea] text-[#188038]",
    PARTIAL_SUBMISSION: "border-[#feefc3] bg-[#fef7e0] text-[#b06000]",
    PENDING_REVIEW: "border-[#feefc3] bg-[#fef7e0] text-[#b06000]",
    REVISION_REQUESTED: "border-[#fad2cf] bg-[#fce8e6] text-[#c5221f]",
    COMPLETED: "border-[#d2e3fc] bg-[#e8f0fe] text-[#1967d2]",
    APPROVED: "border-[#d2e3fc] bg-[#e8f0fe] text-[#1967d2]",
    REJECTED: "border-[#fad2cf] bg-[#fce8e6] text-[#c5221f]",
    EXPIRED: "border-[#bdc1c6] bg-[#f1f3f4] text-[#3c4043]",
    REVOKED: "border-[#fad2cf] bg-[#fce8e6] text-[#c5221f]",
    ARCHIVED: "border-[#dadce0] bg-[#f1f3f4] text-[#5f6368]",
    PURGED: "border-[#dadce0] bg-white text-[#5f6368]",
    PENDING_UPLOAD: "border-[#dadce0] bg-[#f1f3f4] text-[#3c4043]",
    SUBMITTED: "border-[#ceead6] bg-[#e6f4ea] text-[#188038]",
  };

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${
        styles[status] ?? "border-[#dadce0] bg-[#f1f3f4] text-[#3c4043]"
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
    <div className="space-y-2 rounded-xl border border-[#dadce0] bg-white p-4">
      {steps.map((label, idx) => {
        const stepNum = idx + 1;
        const done = activeStep > stepNum || activeStep === 4;
        const current = activeStep === stepNum && activeStep < 4;
        return (
          <div key={label} className="flex items-center gap-2.5 text-xs">
            {done ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-[#1967d2]" />
            ) : current ? (
              <Loader2 className="h-4 w-4 shrink-0 animate-spin text-[#188038]" />
            ) : (
              <span className="h-4 w-4 shrink-0 rounded-full border border-[#dadce0] bg-[#f1f3f4]" />
            )}
            <span
              className={
                done
                  ? "text-[#1967d2]"
                  : current
                    ? "font-medium text-[#188038]"
                    : "text-[#5f6368]"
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
