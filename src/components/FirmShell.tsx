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
  CreditCard,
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
    { href: "/billing", label: "Plans & Storage", icon: CreditCard },
    { href: "/settings", label: "Settings", icon: Settings },
  ];

  const handleLogout = async () => {
    await logout();
    router.push("/auth/login");
  };

  return (
    <div className="min-h-screen bg-[#f8f9fa] text-[#202124]">
      <header className="sticky top-0 z-30 border-b border-[#dadce0] bg-white/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-4">
            <Link
              href="/dashboard"
              className="flex items-center gap-2.5 text-base font-semibold tracking-tight text-[#202124]"
            >
              <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#e8f0fe] text-[#1967d2] ring-1 ring-[#d2e3fc]">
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
                className="inline-flex items-center gap-2 rounded-full border border-[#aecbfa] bg-[#e8f0fe] px-3 py-1.5 text-xs font-medium text-[#1967d2] transition hover:bg-[#d2e3fc]"
                title="Click to lock vault and zeroize keys in memory"
              >
                <Unlock className="h-3.5 w-3.5 text-[#1967d2]" />
                <span>
                  Vault Unlocked • {formatCountdown(autoLockSecondsRemaining)}
                </span>
              </button>
            )}

            {vaultState === "LOCKED" && (
              <button
                type="button"
                onClick={() => setUnlockModalOpen(true)}
                className="inline-flex items-center gap-2 rounded-full border border-[#fde293] bg-[#fef7e0] px-3 py-1.5 text-xs font-medium text-[#b06000] transition hover:bg-[#feefc3]"
              >
                <Lock className="h-3.5 w-3.5 text-[#b06000]" />
                <span>Vault Locked • Click to Unlock</span>
              </button>
            )}

            {vaultState === "UNINITIALIZED" && (
              <Link
                href="/vault/setup"
                className="inline-flex items-center gap-2 rounded-full border border-[#f6aea9] bg-[#fce8e6] px-3 py-1.5 text-xs font-medium text-[#c5221f] transition hover:bg-[#fad2cf]"
              >
                <ShieldAlert className="h-3.5 w-3.5 text-[#d93025]" />
                <span>Vault Setup Required</span>
              </Link>
            )}

            {vaultState === "PENDING_KEY_GRANT" && (
              <span className="inline-flex items-center gap-2 rounded-full border border-[#fde293] bg-[#fef7e0] px-3 py-1.5 text-xs font-medium text-[#b06000]">
                <Lock className="h-3.5 w-3.5" />
                <span>Pending Owner Key Grant</span>
              </span>
            )}

            {user && (
              <div className="hidden items-center gap-2 border-l border-[#dadce0] pl-3 sm:flex">
                <div className="text-right">
                  <div className="text-xs font-medium text-[#202124]">
                    {user.fullName}
                  </div>
                  <div className="text-[11px] text-[#5f6368]">
                    {user.firmName} • {user.role}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="rounded-lg p-2 text-[#5f6368] transition hover:bg-[#f1f3f4] hover:text-[#202124]"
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
                    ? "bg-[#f1f3f4] text-[#202124]"
                    : "text-[#5f6368] hover:bg-[#f1f3f4] hover:text-[#202124]"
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
