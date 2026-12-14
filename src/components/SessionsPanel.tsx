"use client";

import React, { useCallback, useEffect, useState } from "react";
import { MonitorSmartphone } from "lucide-react";

interface SessionRow {
  id: string;
  ipAddress: string | null;
  userAgent: string | null;
  createdAt: string;
  current: boolean;
}

function describeAgent(ua: string | null): string {
  if (!ua) return "Unknown device";
  const browser = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome"
    : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android"
    : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

export function SessionsPanel() {
  const [sessions, setSessions] = useState<SessionRow[]>([]);
  const load = useCallback(async () => {
    const res = await fetch("/api/v1/auth/sessions", { credentials: "include", cache: "no-store" });
    if (res.ok) setSessions((await res.json()).sessions ?? []);
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => { void load(); }, 0);
    return () => clearTimeout(timer);
  }, [load]);

  const revoke = async (id: string) => {
    await fetch(`/api/v1/auth/sessions/${id}`, { method: "DELETE", credentials: "include" });
    void load();
  };
  const revokeOthers = async () => {
    await fetch("/api/v1/auth/sessions", { method: "DELETE", credentials: "include" });
    void load();
  };

  return (
    <div className="mt-6 rounded-2xl border border-slate-800 bg-[#0f1624] p-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <MonitorSmartphone className="h-4 w-4 text-emerald-400" />
          Active sign-ins
        </div>
        {sessions.length > 1 && (
          <button type="button" onClick={revokeOthers}
            className="rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-500/10">
            Sign out all other devices
          </button>
        )}
      </div>
      <ul className="mt-4 divide-y divide-slate-800 text-xs text-slate-300">
        {sessions.map((s) => (
          <li key={s.id} className="flex items-center justify-between py-2.5">
            <div>
              <div className="font-medium text-slate-100">
                {describeAgent(s.userAgent)} {s.current && <span className="ml-1 text-emerald-300">(this device)</span>}
              </div>
              <div className="text-slate-500">
                {s.ipAddress ?? "unknown IP"} · signed in {new Date(s.createdAt).toLocaleString()}
              </div>
            </div>
            {!s.current && (
              <button type="button" onClick={() => revoke(s.id)}
                className="rounded-lg border border-slate-700 px-3 py-1 hover:bg-slate-800">
                Sign out
              </button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
