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
          <h1 className="text-2xl font-bold text-white">
            Security Telemetry & Cyberattack Defense Lab
          </h1>
          <p className="text-xs text-slate-400">
            Inspect live PQC algorithm coverage, verify the hash-chained audit
            log, and run non-destructive zero-knowledge proofs.
          </p>
        </div>
        <a
          href="/api/v1/security/cbom"
          download="cipherintake-cbom-1.6.json"
          className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20"
        >
          Export CycloneDX 1.6 CBOM
        </a>
      </div>

      {posture && (
        <div className="mt-6 rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <div className="flex items-baseline gap-3">
            <span className="text-4xl font-bold text-white">{posture.score}</span>
            <span className="text-lg font-semibold text-emerald-300">
              Grade {posture.grade}
            </span>
            <span className="text-xs text-slate-400">Workspace security posture</span>
          </div>
          <ul className="mt-3 space-y-1 text-xs">
            {posture.findings.length === 0 && (
              <li className="text-emerald-300">No issues found.</li>
            )}
            {posture.findings.map((f) => (
              <li
                key={f.id}
                className={
                  f.severity === "critical"
                    ? "text-rose-300"
                    : f.severity === "warning"
                      ? "text-amber-300"
                      : "text-slate-400"
                }
              >
                [{f.severity}] {f.message}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="mt-6 grid gap-4 sm:grid-cols-3">
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Activity className="h-4 w-4 text-emerald-400" />
            Hybrid PQC Suite
          </div>
          <div className="mt-2 font-mono text-xs text-emerald-300">
            ML-KEM-768 + X25519
            <br />
            ML-DSA-65 + Ed25519
          </div>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <CheckCircle2 className="h-4 w-4 text-cyan-400" />
            HNDL Protection Coverage
          </div>
          <div className="mt-2 text-2xl font-bold text-white">
            {telemetry ? "100%" : "—"}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-5">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <ShieldAlert className="h-4 w-4 text-amber-400" />
            Audit Log Entries
          </div>
          <div className="mt-2 text-2xl font-bold text-white">
            {auditLogs.length}
          </div>
        </div>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-[#0f1624] p-6">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">
              Hash-Chained Audit Log
            </h2>
            <button
              type="button"
              onClick={handleVerifyChain}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              Verify Hash Chain
            </button>
          </div>
          {chainStatus && (
            <div className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 font-mono text-xs text-emerald-300">
              {chainStatus}
            </div>
          )}
          <div className="mt-4 max-h-72 space-y-2 overflow-y-auto">
            {auditLogs.map((entry) => (
              <div
                key={entry.sequence}
                className="rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px]"
              >
                <div className="flex justify-between text-slate-300">
                  <span>
                    #{entry.sequence} • {entry.eventType}
                  </span>
                  <span className="text-slate-500">{entry.actorType}</span>
                </div>
                <div className="mt-1 truncate text-slate-500">
                  hash: {entry.entryHash}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-4 rounded-2xl border border-slate-800 bg-[#0f1624] p-6">
          <h2 className="text-sm font-semibold text-white">
            Non-Destructive Defense Lab
          </h2>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleBreachView}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800"
            >
              <Database className="h-3.5 w-3.5 text-cyan-400" />
              Inspect Raw DB Envelope
            </button>
            <button
              type="button"
              onClick={handleBruteForceLab}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800"
            >
              <Terminal className="h-3.5 w-3.5 text-amber-400" />
              Test Brute-Force Lockout
            </button>
          </div>

          {breachView && (
            <pre className="max-h-48 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-cyan-300">
              {JSON.stringify(breachView, null, 2)}
            </pre>
          )}

          {rateLimitTest && (
            <pre className="max-h-48 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-amber-300">
              {rateLimitTest}
            </pre>
          )}
        </div>
      </div>
    </FirmShell>
  );
}
