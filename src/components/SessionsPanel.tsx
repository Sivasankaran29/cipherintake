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
    <div className="mt-6 rounded-2xl border border-[#dadce0] bg-white p-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm font-semibold text-[#202124]">
          <MonitorSmartphone className="h-4 w-4 text-[#1967d2]" />
          Active sign-ins
        </div>
        {sessions.length > 1 && (
          <button type="button" onClick={revokeOthers}
            className="rounded-lg border border-[#f6aea9] px-3 py-1.5 text-xs text-[#c5221f] hover:bg-[#fce8e6]">
            Sign out all other devices
          </button>
        )}
      </div>
      <ul className="mt-4 divide-y divide-[#e8eaed] text-xs text-[#3c4043]">
        {sessions.map((s) => (
          <li key={s.id} className="flex items-center justify-between py-2.5">
            <div>
              <div className="font-medium text-[#202124]">
                {describeAgent(s.userAgent)} {s.current && <span className="ml-1 text-[#1967d2]">(this device)</span>}
              </div>
              <div className="text-[#5f6368]">
                {s.ipAddress ?? "unknown IP"} · signed in {new Date(s.createdAt).toLocaleString()}
              </div>
            </div>
            {!s.current && (
              <button type="button" onClick={() => revoke(s.id)}
                className="rounded-lg border border-[#dadce0] px-3 py-1 hover:bg-[#f1f3f4]">
                Sign out
              </button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
