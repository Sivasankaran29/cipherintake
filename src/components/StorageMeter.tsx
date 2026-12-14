"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { formatBytes } from "@/lib/billing";

export function StorageMeter() {
  const [q, setQ] = useState<{ plan: string; limitBytes: number; usedBytes: number } | null>(null);
  useEffect(() => {
    fetch("/api/v1/billing", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => d && setQ(d.quota))
      .catch(() => {});
  }, []);
  if (!q) return null;
  const pct = Math.min(100, (q.usedBytes / q.limitBytes) * 100);
  const warn = pct >= 80;
  return (
    <Link
      href="/billing"
      className="block rounded-2xl border border-[#dadce0] bg-white p-4 transition hover:shadow-md"
    >
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-[#202124]">Storage · {q.plan === "PRO" ? "Pro" : "Free"} plan</span>
        <span className="text-[#5f6368]">
          {formatBytes(q.usedBytes)} of {formatBytes(q.limitBytes)}
        </span>
      </div>
      <div className="mt-2 h-2 overflow-hidden rounded-full bg-[#e8eaed]">
        <div
          className={`h-full rounded-full ${warn ? "bg-[#d93025]" : "bg-[#1a73e8]"}`}
          style={{ width: `${Math.max(pct, 1)}%` }}
        />
      </div>
      {warn && (
        <p className="mt-2 text-xs text-[#c5221f]">
          Running low on space. Upgrade so clients can keep uploading.
        </p>
      )}
    </Link>
  );
}
