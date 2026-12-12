"use client";

import React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  FilePlus2,
  FolderKanban,
  LayoutDashboard,
  Lock,
  LogOut,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import { useVault } from "@/lib/client/vault-context";
import { PqcShieldBadge } from "./PqcBadges";
import { VaultUnlockModal } from "./VaultUnlockModal";

function formatCountdown(seconds: number | null): string {
  if (seconds === null) return "";
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function FirmShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const {
    vaultState,
    user,
    autoLockSecondsRemaining,
    setUnlockModalOpen,
    lockVault,
    logout,
  } = useVault();

  const navItems = [
    { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
    { href: "/requests/new", label: "New Request", icon: FilePlus2 },
    { href: "/templates", label: "Templates", icon: FolderKanban },
    { href: "/security", label: "Security Lab", icon: ShieldAlert },
    { href: "/verify", label: "Verify Receipt", icon: ShieldCheck },
    { href: "/settings", label: "Settings", icon: Settings },
  ];

  const handleLogout = async () => {
    await logout();
    router.push("/auth/login");
  };

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#090d16]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-4">
            <Link
              href="/dashboard"
              className="flex items-center gap-2.5 text-base font-semibold tracking-tight text-white"
            >
              <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
                <ShieldCheck className="h-4 w-4" />
              </span>
              <span>CipherIntake</span>
            </Link>
            <div className="hidden lg:block">
              <PqcShieldBadge compact />
            </div>
          </div>

          <div className="flex items-center gap-3">
            {vaultState === "UNLOCKED" && (
              <button
                type="button"
                onClick={lockVault}
                className="inline-flex items-center gap-2 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20"
                title="Click to lock vault and zeroize keys in memory"
              >
                <Unlock className="h-3.5 w-3.5 text-emerald-400" />
                <span>
                  Vault Unlocked • {formatCountdown(autoLockSecondsRemaining)}
                </span>
              </button>
            )}

            {vaultState === "LOCKED" && (
              <button
                type="button"
                onClick={() => setUnlockModalOpen(true)}
                className="inline-flex items-center gap-2 rounded-full border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-300 transition hover:bg-amber-500/25"
              >
                <Lock className="h-3.5 w-3.5 text-amber-400" />
                <span>Vault Locked • Click to Unlock</span>
              </button>
            )}

            {vaultState === "UNINITIALIZED" && (
              <Link
                href="/vault/setup"
                className="inline-flex items-center gap-2 rounded-full border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-300 transition hover:bg-rose-500/25"
              >
                <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                <span>Vault Setup Required</span>
              </Link>
            )}

            {vaultState === "PENDING_KEY_GRANT" && (
              <span className="inline-flex items-center gap-2 rounded-full border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-300">
                <Lock className="h-3.5 w-3.5" />
                <span>Pending Owner Key Grant</span>
              </span>
            )}

            {user && (
              <div className="hidden items-center gap-2 border-l border-slate-800 pl-3 sm:flex">
                <div className="text-right">
                  <div className="text-xs font-medium text-slate-200">
                    {user.fullName}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {user.firmName} • {user.role}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="rounded-lg p-2 text-slate-400 transition hover:bg-slate-800 hover:text-slate-200"
                  title="Sign Out & Lock Vault"
                  aria-label="Sign Out"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            )}
          </div>
        </div>

        <nav
          aria-label="Firm workspace navigation"
          className="mx-auto flex max-w-7xl items-center gap-1 overflow-x-auto px-4 pb-2 sm:px-6"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active =
              pathname === item.href ||
              (item.href !== "/dashboard" && pathname.startsWith(item.href));
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`inline-flex shrink-0 items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-slate-800 text-white"
                    : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </Link>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">{children}</main>

      <VaultUnlockModal />
    </div>
  );
}
