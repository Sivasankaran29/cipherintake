"use client";

import React, { useEffect, useState } from "react";
import { KeyRound, RefreshCw, UserPlus } from "lucide-react";
import { apiError } from "@/lib/client/api";
import { FirmShell } from "@/components/FirmShell";
import { useVault } from "@/lib/client/vault-context";
import { SessionsPanel } from "@/components/SessionsPanel";

interface StaffMember {
  id: string;
  email: string;
  fullName: string;
  role: string;
  vaultKeyStatus: string;
}

export default function SettingsPage() {
  const { user, activePublicKey } = useVault();
  const [staff, setStaff] = useState<StaffMember[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteName, setInviteName] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const loadSettings = async () => {
    const res = await fetch("/api/v1/settings/workspace", {
      credentials: "include",
    });
    if (res.ok) {
      const data = await res.json();
      setStaff(data.staffMembers ?? []);
    }
  };

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const res = await fetch("/api/v1/settings/workspace", {
        credentials: "include",
      });
      if (res.ok && !cancelled) {
        const data = await res.json();
        setStaff(data.staffMembers ?? []);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    const res = await fetch("/api/v1/settings/staff/invite", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({ email: inviteEmail, fullName: inviteName }),
    });
    const data = await res.json();
    if (res.ok) {
      setMsg(`Invitation recorded for ${inviteEmail}. Invite emails and sign-up are not built yet.`);
      setInviteEmail("");
      setInviteName("");
      await loadSettings();
    } else {
      setMsg(apiError(data, "Failed to invite staff."));
    }
  };

  return (
    <FirmShell>
      <h1 className="text-2xl font-bold text-[#202124]">
        Workspace & PQC Key Settings
      </h1>
      <p className="text-xs text-[#5f6368]">
        Manage staff access, zero-knowledge key grants, and workspace PQC
        keypair versions.
      </p>

      {msg && (
        <div className="mt-4 rounded-xl border border-[#d2e3fc] bg-[#e8f0fe] px-4 py-2.5 text-xs text-[#174ea6]">
          {msg}
        </div>
      )}

      <SessionsPanel />

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#202124]">
            <KeyRound className="h-4 w-4 text-[#1967d2]" />
            Active Workspace PQC Keypair
          </div>
          <div className="mt-4 space-y-2 font-mono text-xs text-[#3c4043]">
            <div>Firm: {user?.firmName}</div>
            <div>Key Version: v{activePublicKey?.keyVersion ?? 1}</div>
            <div className="truncate">
              Fingerprint: {activePublicKey?.firmKeyFingerprint ?? "—"}
            </div>
          </div>
          <button
            type="button"
            onClick={() =>
              setMsg(
                "Key rotation (vN -> vN+1) requires Owner Vault Unlocked."
              )
            }
            className="mt-4 inline-flex items-center gap-1.5 rounded-xl border border-[#dadce0] bg-white px-3.5 py-2 text-xs text-[#202124] hover:bg-[#f1f3f4]"
          >
            <RefreshCw className="h-3.5 w-3.5 text-[#b06000]" />
            Rotate Workspace Keypair
          </button>
        </div>

        <div className="rounded-2xl border border-[#dadce0] bg-white p-6">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#202124]">
            <UserPlus className="h-4 w-4 text-[#188038]" />
            Invite Staff Reviewer
          </div>
          <form onSubmit={handleInvite} className="mt-4 space-y-3">
            <input
              type="text"
              required
              value={inviteName}
              onChange={(e) => setInviteName(e.target.value)}
              placeholder="Staff Full Name"
              className="w-full rounded-xl border border-[#dadce0] bg-white px-3 py-2 text-xs text-[#202124]"
            />
            <input
              type="email"
              required
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="staff@firm.com"
              className="w-full rounded-xl border border-[#dadce0] bg-white px-3 py-2 text-xs text-[#202124]"
            />
            <button
              type="submit"
              className="rounded-xl bg-[#1a73e8] px-4 py-2 text-xs font-semibold text-white hover:bg-[#1765cc] hover:shadow-md"
            >
              Send Staff Invite
            </button>
          </form>

          {staff.length > 0 && (
            <div className="mt-5 space-y-2 border-t border-[#dadce0] pt-4">
              {staff.map((s) => (
                <div
                  key={s.id}
                  className="flex items-center justify-between text-xs"
                >
                  <div>
                    <div className="font-medium text-[#202124]">{s.fullName}</div>
                    <div className="text-[#5f6368]">{s.email}</div>
                  </div>
                  <span className="rounded-full border border-[#dadce0] bg-white px-2.5 py-0.5 text-[10px] text-[#3c4043]">
                    {s.vaultKeyStatus}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </FirmShell>
  );
}
