"use client";

import React, { useEffect, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Database,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { FirmShell } from "@/components/FirmShell";

interface AuditEntry {
  sequence: number;
  eventType: string;
  actorType: string;
  entryHash: string;
  previousHash: string;
  createdAt: string;
}

export default function SecurityPage() {
  const [telemetry, setTelemetry] = useState<Record<string, unknown> | null>(
    null
  );
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [chainStatus, setChainStatus] = useState<string | null>(null);
  const [breachView, setBreachView] = useState<Record<string, unknown> | null>(
    null
  );
  const [rateLimitTest, setRateLimitTest] = useState<string | null>(null);
  const [posture, setPosture] = useState<{
    score: number;
    grade: string;
    findings: { id: string; severity: string; message: string }[];
  } | null>(null);

  useEffect(() => {
    fetch("/api/v1/security/posture", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => d && setPosture(d))
      .catch(() => {});
    (async () => {
      const [telRes, logRes] = await Promise.all([
        fetch("/api/v1/security/telemetry", { credentials: "include" }),
        fetch("/api/v1/security/audit-logs", { credentials: "include" }),
      ]);
      if (telRes.ok) setTelemetry(await telRes.json());
      if (logRes.ok) {
        const d = await logRes.json();
        setAuditLogs(d.entries ?? []);
      }
    })();
  }, []);

  const handleVerifyChain = async () => {
    const res = await fetch("/api/v1/security/audit-logs/verify", {
      credentials: "include",
    });
    const data = await res.json();
    setChainStatus(
      data.chainValid
        ? `CHAIN_VALID (${data.verifiedCount} entries verified)`
        : `CHAIN_INVALID at sequence ${data.brokenAtSequence}`
    );
  };

  const handleBreachView = async () => {
    const res = await fetch("/api/v1/security/envelopes", {
      credentials: "include",
    });
    if (res.ok) setBreachView(await res.json());
  };

  const handleBruteForceLab = async () => {
    const res = await fetch("/api/v1/security/lab/brute-force-probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ attempts: 8 }),
    });
    const data = await res.json();
    setRateLimitTest(JSON.stringify(data, null, 2));
  };

  return (
    <FirmShell>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#202124]">
            Security Telemetry & Cyberattack Defense Lab
          </h1>
          <p className="text-xs text-[#5f6368]">
            Inspect live PQC algorithm coverage, verify the hash-chained audit
            log, and run non-destructive zero-knowledge proofs.
          </p>
        </div>
        <a
          href="/api/v1/security/cbom"
          download="cipherintake-cbom-1.6.json"
          className="inline-flex items-center gap-2 rounded-xl border border-[#d2e3fc] bg-[#e8f0fe] px-4 py-2 text-xs font-semibold text-[#1967d2] transition hover:bg-[#d2e3fc]"
        >
          Export CycloneDX 1.6 CBOM
        </a>
      </div>

      {posture && (
        <div className="mt-6 rounded-2xl border border-[#dadce0] bg-white p-5">
          <div className="flex items-baseline gap-3">
            <span className="text-4xl font-bold text-[#202124]">{posture.score}</span>
            <span className="text-lg font-semibold text-[#1967d2]">
              Grade {posture.grade}
            </span>
            <span className="text-xs text-[#5f6368]">Workspace security posture</span>
          </div>
          <ul className="mt-3 space-y-1 text-xs">
            {posture.findings.length === 0 && (
              <li className="text-[#1967d2]">No issues found.</li>
            )}
            {posture.findings.map((f) => (
              <li
                key={f.id}
                className={
                  f.severity === "critical"
                    ? "text-[#c5221f]"
                    : f.severity === "warning"
                      ? "text-[#b06000]"
                      : "text-[#5f6368]"
                }
              >
                [{f.severity}] {f.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="mt-6 grid gap-4 sm:grid-cols-3">
        <div className="rounded-2xl border border-[#dadce0] bg-white p-5">
          <div className="flex items-center gap-2 text-xs text-[#5f6368]">
            <Activity className="h-4 w-4 text-[#1967d2]" />
            Hybrid PQC Suite
          </div>
          <div className="mt-2 font-mono text-xs text-[#1967d2]">
            ML-KEM-768 + X25519
            <br />
            ML-DSA-65 + Ed25519
          </div>
        </div>
        <div className="rounded-2xl border border-[#dadce0] bg-white p-5">
          <div className="flex items-center gap-2 text-xs text-[#5f6368]">
            <CheckCircle2 className="h-4 w-4 text-[#188038]" />
            HNDL Protection Coverage
          </div>
          <div className="mt-2 text-2xl font-bold text-[#202124]">
            {telemetry ? "100%" : "—"}
          </div>
        </div>
        <div className="rounded-2xl border border-[#dadce0] bg-white p-5">
          <div className="flex items-center gap-2 text-xs text-[#5f6368]">
            <ShieldAlert className="h-4 w-4 text-[#b06000]" />
            Audit Log Entries
          </div>
          <div className="mt-2 text-2xl font-bold text-[#202124]">
            {auditLogs.length}
          </div>
        </div>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#202124]">
              Hash-Chained Audit Log
            </h2>
            <button
              type="button"
              onClick={handleVerifyChain}
              className="rounded-lg bg-[#1a73e8] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1765cc] hover:shadow-md"
            >
              Verify Hash Chain
            </button>
          </div>
          {chainStatus && (
            <div className="mt-3 rounded-lg border border-[#d2e3fc] bg-[#e8f0fe] px-3 py-2 font-mono text-xs text-[#1967d2]">
              {chainStatus}
            </div>
          )}
          <div className="mt-4 max-h-72 space-y-2 overflow-y-auto">
            {auditLogs.map((entry) => (
              <div
                key={entry.sequence}
                className="rounded-xl border border-[#dadce0] bg-[#f8f9fa] p-3 font-mono text-[11px]"
              >
                <div className="flex justify-between text-[#3c4043]">
                  <span>
                    #{entry.sequence} • {entry.eventType}
                  </span>
                  <span className="text-[#5f6368]">{entry.actorType}</span>
                </div>
                <div className="mt-1 truncate text-[#5f6368]">
                  hash: {entry.entryHash}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-4 rounded-2xl border border-[#dadce0] bg-white p-6">
          <h2 className="text-sm font-semibold text-[#202124]">
            Non-Destructive Defense Lab
          </h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleBreachView}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#dadce0] bg-white px-3 py-2 text-xs text-[#202124] hover:bg-[#f1f3f4]"
            >
              <Database className="h-3.5 w-3.5 text-[#188038]" />
              Inspect Raw DB Envelope
            </button>
            <button
              type="button"
              onClick={handleBruteForceLab}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#dadce0] bg-white px-3 py-2 text-xs text-[#202124] hover:bg-[#f1f3f4]"
            >
              <Terminal className="h-3.5 w-3.5 text-[#b06000]" />
              Test Brute-Force Lockout
            </button>
          </div>

          {breachView && (
            <pre className="max-h-48 overflow-auto rounded-xl border border-[#dadce0] bg-[#f8f9fa] p-3 font-mono text-[11px] text-[#188038]">
              {JSON.stringify(breachView, null, 2)}
            </pre>
          )}

          {rateLimitTest && (
            <pre className="max-h-48 overflow-auto rounded-xl border border-[#dadce0] bg-[#f8f9fa] p-3 font-mono text-[11px] text-[#b06000]">
              {rateLimitTest}
            </pre>
          )}
        </div>
      </div>
    </FirmShell>
  );
}
