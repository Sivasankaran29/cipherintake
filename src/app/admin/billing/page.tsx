"use client";

import React, { useState } from "react";

interface Pending {
  id: string;
  workspaceName: string;
  amountInr: number;
  payerReference: string;
  createdAt: string;
}

export default function AdminBillingPage() {
  const [secret, setSecret] = useState("");
  const [items, setItems] = useState<Pending[] | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const headers = () => ({ Authorization: `Bearer ${secret}`, "Content-Type": "application/json" });

  const load = async () => {
    setErr(null);
    const res = await fetch("/api/v1/billing/admin", { headers: headers() });
    if (!res.ok) {
      setItems(null);
      setErr("Wrong admin secret.");
      return;
    }
    setItems((await res.json()).pending);
  };

  const act = async (paymentId: string, action: "APPROVE" | "REJECT") => {
    await fetch("/api/v1/billing/admin", { method: "POST", headers: headers(), body: JSON.stringify({ paymentId, action }) });
    load();
  };

  return (
    <main className="mx-auto max-w-3xl px-4 py-10">
      <h1 className="text-2xl font-semibold text-[#202124]">Payment approvals</h1>
      <p className="mt-1 text-sm text-[#5f6368]">
        Check your GPay history for the UTR, then approve to activate 30 days of Pro.
      </p>
      <div className="mt-5 flex gap-2">
        <input
          type="password"
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          placeholder="Admin secret"
          className="flex-1 rounded-lg border border-[#dadce0] px-3 py-2 text-sm"
        />
        <button onClick={load} className="rounded-full bg-[#1a73e8] px-5 py-2 text-sm font-semibold text-white">
          Load
        </button>
      </div>
      {err && <p className="mt-3 text-sm text-[#c5221f]">{err}</p>}
      {items && (
        <ul className="mt-6 space-y-3">
          {items.length === 0 && <li className="text-sm text-[#5f6368]">No pending payments.</li>}
          {items.map((p) => (
            <li key={p.id} className="flex items-center justify-between rounded-2xl border border-[#dadce0] bg-white p-4 text-sm">
              <div>
                <div className="font-medium text-[#202124]">{p.workspaceName}</div>
                <div className="text-xs text-[#5f6368]">
                  ₹{p.amountInr} · UTR <span className="font-mono">{p.payerReference}</span> ·{" "}
                  {new Date(p.createdAt).toLocaleString()}
                </div>
              </div>
              <div className="flex gap-2">
                <button onClick={() => act(p.id, "APPROVE")} className="rounded-full bg-[#188038] px-4 py-1.5 text-xs font-semibold text-white">
                  Approve
                </button>
                <button onClick={() => act(p.id, "REJECT")} className="rounded-full border border-[#dadce0] px-4 py-1.5 text-xs font-semibold text-[#c5221f]">
                  Reject
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </main>
  );
}
