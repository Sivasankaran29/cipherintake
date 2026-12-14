"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Check, Copy, Smartphone } from "lucide-react";
import { FirmShell } from "@/components/FirmShell";
import { apiError } from "@/lib/client/api";
import { formatBytes, type PlanDef } from "@/lib/billing";
import { generateLocalQrSvg } from "@/lib/client/qr";

interface BillingData {
  quota: { plan: "FREE" | "PRO"; expiresAt: string | null; limitBytes: number; usedBytes: number };
  plans: PlanDef[];
  payments: { id: string; amountInr: number; payerReference: string; status: string; createdAt: string }[];
  canManage: boolean;
  payment: { upiId: string | null; gpayNumber: string | null; payeeName: string; amountInr: number; upiLink: string | null };
}

const statusStyle: Record<string, string> = {
  PENDING: "bg-[#fef7e0] text-[#b06000]",
  APPROVED: "bg-[#e6f4ea] text-[#188038]",
  REJECTED: "bg-[#fce8e6] text-[#c5221f]",
};

export default function BillingPage() {
  const [data, setData] = useState<BillingData | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [ref, setRef] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/v1/billing", { credentials: "include" });
    if (res.ok) setData(await res.json());
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  useEffect(() => {
    const link = data?.payment.upiLink;
    if (link) generateLocalQrSvg(link).then(setQr).catch(() => {});
  }, [data?.payment.upiLink]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setMsg(null);
    const res = await fetch("/api/v1/billing/payments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ reference: ref }),
    });
    const body = await res.json().catch(() => ({}));
    setBusy(false);
    if (res.ok) {
      setMsg({ ok: true, text: "Thanks! We'll confirm your payment shortly and activate Pro." });
      setRef("");
      load();
    } else setMsg({ ok: false, text: apiError(body, "Could not submit payment.") });
  };

  if (!data)
    return (
      <FirmShell>
        <p className="text-sm text-[#5f6368]">Loading plans…</p>
      </FirmShell>
    );

  const { quota, plans, payment } = data;
  const pct = Math.min(100, (quota.usedBytes / quota.limitBytes) * 100);
  const pro = plans.find((p) => p.id === "PRO")!;
  const free = plans.find((p) => p.id === "FREE")!;

  return (
    <FirmShell>
      <h1 className="text-2xl font-semibold text-[#202124]">Plans &amp; Storage</h1>
      <p className="mt-1 text-sm text-[#5f6368]">Start free. Upgrade only when you need more space.</p>

      <section className="mt-6 rounded-2xl border border-[#dadce0] bg-white p-5">
        <div className="flex items-baseline justify-between">
          <h2 className="text-sm font-semibold text-[#202124]">
            Your storage · {quota.plan === "PRO" ? "Pro" : "Free"} plan
          </h2>
          <span className="text-xs text-[#5f6368]">
            {formatBytes(quota.usedBytes)} of {formatBytes(quota.limitBytes)} used
          </span>
        </div>
        <div className="mt-3 h-2.5 overflow-hidden rounded-full bg-[#e8eaed]">
          <div
            className={`h-full rounded-full ${pct >= 80 ? "bg-[#d93025]" : "bg-[#1a73e8]"}`}
            style={{ width: `${Math.max(pct, 1)}%` }}
          />
        </div>
        {quota.expiresAt && (
          <p className="mt-2 text-xs text-[#5f6368]">
            Pro active until {new Date(quota.expiresAt).toLocaleDateString()}
          </p>
        )}
      </section>

      <div className="mt-6 grid gap-4 md:grid-cols-2">
        {[free, pro].map((p) => {
          const current = quota.plan === p.id;
          return (
            <div
              key={p.id}
              className={`rounded-2xl border p-6 ${p.id === "PRO" ? "border-[#1a73e8] ring-1 ring-[#d2e3fc]" : "border-[#dadce0]"} bg-white`}
            >
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-semibold text-[#202124]">{p.name}</h3>
                {current && (
                  <span className="rounded-full bg-[#e8f0fe] px-2.5 py-0.5 text-xs font-medium text-[#1967d2]">
                    Current plan
                  </span>
                )}
              </div>
              <p className="mt-2 text-3xl font-semibold text-[#202124]">
                {p.priceUsd === 0 ? "Free" : `$${p.priceUsd}`}
                {p.priceUsd > 0 && <span className="text-sm font-normal text-[#5f6368]"> / month</span>}
              </p>
              <p className="text-sm text-[#5f6368]">{formatBytes(p.storageBytes)} storage</p>
              <ul className="mt-4 space-y-2 text-sm text-[#3c4043]">
                {p.features.map((f) => (
                  <li key={f} className="flex items-start gap-2">
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-[#188038]" />
                    {f}
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>

      {quota.plan === "FREE" && (
        <section className="mt-6 rounded-2xl border border-[#dadce0] bg-white p-6">
          <h2 className="flex items-center gap-2 text-lg font-semibold text-[#202124]">
            <Smartphone className="h-5 w-5 text-[#1a73e8]" /> Upgrade to Pro with Google Pay
          </h2>
          {!data.canManage ? (
            <p className="mt-2 text-sm text-[#5f6368]">Ask your firm owner to upgrade the workspace.</p>
          ) : !payment.gpayNumber && !payment.upiId ? (
            <p className="mt-2 text-sm text-[#b06000]">Payments are not configured yet. Please check back soon.</p>
          ) : (
            <div className="mt-4 grid gap-6 md:grid-cols-2">
              <ol className="space-y-3 text-sm text-[#3c4043]">
                <li>
                  <b>1.</b> Open Google Pay and send <b>₹{payment.amountInr}</b> (about ${pro.priceUsd}) to
                  {payment.gpayNumber && (
                    <span className="ml-1 inline-flex items-center gap-1 rounded-lg bg-[#f1f3f4] px-2 py-0.5 font-mono">
                      {payment.gpayNumber}
                      <button
                        type="button"
                        aria-label="Copy number"
                        onClick={() => {
                          navigator.clipboard.writeText(payment.gpayNumber!);
                          setCopied(true);
                          setTimeout(() => setCopied(false), 1500);
                        }}
                      >
                        {copied ? <Check className="h-3.5 w-3.5 text-[#188038]" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </span>
                  )}
                  {payment.upiId && <span className="ml-1 font-mono">({payment.upiId})</span>}.
                </li>
                {payment.upiLink && (
                  <li className="md:hidden">
                    <a href={payment.upiLink} className="inline-block rounded-full bg-[#1a73e8] px-4 py-2 text-white">
                      Pay ₹{payment.amountInr} in GPay
                    </a>
                  </li>
                )}
                <li>
                  <b>2.</b> Copy the <b>UPI transaction ID (UTR)</b> from the payment receipt.
                </li>
                <li>
                  <b>3.</b> Paste it below. Pro is activated as soon as the payment is confirmed.
                </li>
              </ol>
              <div>
                {qr && (
                  <div
                    className="mb-3 hidden w-44 md:block"
                    aria-label="UPI QR code"
                    dangerouslySetInnerHTML={{ __html: qr }}
                  />
                )}
                <form onSubmit={submit} className="space-y-3">
                  <label className="block text-xs font-medium text-[#5f6368]">
                    UPI transaction ID (UTR)
                    <input
                      value={ref}
                      onChange={(e) => setRef(e.target.value)}
                      placeholder="e.g. 412345678901"
                      className="mt-1 w-full rounded-lg border border-[#dadce0] px-3 py-2 text-sm"
                      required
                    />
                  </label>
                  <button
                    disabled={busy}
                    className="w-full rounded-full bg-[#1a73e8] py-2.5 text-sm font-semibold text-white hover:bg-[#1765cc] disabled:opacity-50"
                  >
                    {busy ? "Submitting…" : "I've paid · Submit"}
                  </button>
                  {msg && <p className={`text-xs ${msg.ok ? "text-[#188038]" : "text-[#c5221f]"}`}>{msg.text}</p>}
                </form>
              </div>
            </div>
          )}
        </section>
      )}

      {data.payments.length > 0 && (
        <section className="mt-6 rounded-2xl border border-[#dadce0] bg-white p-5">
          <h2 className="text-sm font-semibold text-[#202124]">Payment history</h2>
          <ul className="mt-3 divide-y divide-[#e8eaed] text-sm">
            {data.payments.map((p) => (
              <li key={p.id} className="flex items-center justify-between py-2">
                <span className="text-[#3c4043]">
                  ₹{p.amountInr} · <span className="font-mono text-xs">{p.payerReference}</span> ·{" "}
                  {new Date(p.createdAt).toLocaleDateString()}
                </span>
                <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${statusStyle[p.status]}`}>
                  {p.status.toLowerCase()}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </FirmShell>
  );
}
