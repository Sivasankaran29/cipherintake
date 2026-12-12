"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import {
  type OwnerVaultKeyBundle,
  type PersonalStaffVaultBundle,
  type StaffKeyGrantEnvelope,
  type WorkspaceKeyring,
  type WorkspacePublicKeyVersion,
  unlockOwnerVaultWithPassphrase,
  unlockOwnerVaultWithRecoveryMnemonic,
  unlockPersonalStaffVault,
  decryptStaffKeyGrant,
  zeroize,
} from "@/lib/crypto";

export type VaultState =
  | "LOADING"
  | "UNAUTHENTICATED"
  | "UNINITIALIZED"
  | "PENDING_KEY_GRANT"
  | "LOCKED"
  | "UNLOCKED";

export interface SessionUser {
  userId: string;
  firmId: string;
  firmName: string;
  email: string;
  fullName: string;
  role: "OWNER" | "STAFF_REVIEWER";
  vaultKeyStatus: string;
}

interface VaultContextValue {
  vaultState: VaultState;
  user: SessionUser | null;
  keyring: WorkspaceKeyring | null;
  publicKeyVersions: WorkspacePublicKeyVersion[];
  activePublicKey: WorkspacePublicKeyVersion | null;
  autoLockSecondsRemaining: number | null;
  unlockModalOpen: boolean;
  setUnlockModalOpen: (open: boolean) => void;
  refreshSession: () => Promise<void>;
  unlockWithPassphrase: (passphrase: string) => Promise<void>;
  unlockWithRecoveryMnemonic: (mnemonic: string) => Promise<void>;
  lockVault: () => void;
  logout: () => Promise<void>;
}

const VaultContext = createContext<VaultContextValue | null>(null);

const DEFAULT_AUTOLOCK_SECONDS = 15 * 60; // 15 minutes

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const [vaultState, setVaultState] = useState<VaultState>("LOADING");
  const [user, setUser] = useState<SessionUser | null>(null);
  const [keyring, setKeyring] = useState<WorkspaceKeyring | null>(null);
  const [publicKeyVersions, setPublicKeyVersions] = useState<
    WorkspacePublicKeyVersion[]
  >([]);
  const [autoLockSecondsRemaining, setAutoLockSecondsRemaining] = useState<
    number | null
  >(null);
  const [unlockModalOpen, setUnlockModalOpen] = useState(false);

  // Volatile in-memory VMK reference for zeroization on lock
  const vmkRef = useRef<Uint8Array<ArrayBuffer> | null>(null);

  const lockVault = useCallback(() => {
    if (vmkRef.current) {
      zeroize(vmkRef.current);
      vmkRef.current = null;
    }
    setKeyring(null);
    setAutoLockSecondsRemaining(null);
    setVaultState((prev) =>
      prev === "UNLOCKED" || prev === "LOCKED" ? "LOCKED" : prev
    );
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const res = await fetch("/api/v1/auth/me", {
        method: "GET",
        credentials: "include",
        cache: "no-store",
      });
      if (!res.ok) {
        setUser(null);
        setVaultState("UNAUTHENTICATED");
        return;
      }
      const data = await res.json();
      const u: SessionUser = {
        userId: data.user.id,
        firmId: data.user.workspaceId,
        firmName: data.workspace?.name ?? "CipherIntake Workspace",
        email: data.user.email,
        fullName: data.user.fullName,
        role: data.user.role,
        vaultKeyStatus: data.user.vaultKeyStatus,
      };
      setUser(u);

      if (data.firmPublicKeys) {
        setPublicKeyVersions(data.firmPublicKeys);
      }

      if (u.vaultKeyStatus === "UNINITIALIZED") {
        setVaultState("UNINITIALIZED");
      } else if (u.vaultKeyStatus === "PENDING_KEY_GRANT") {
        setVaultState("PENDING_KEY_GRANT");
      } else if (vmkRef.current && keyring) {
        setVaultState("UNLOCKED");
      } else {
        setVaultState("LOCKED");
      }
    } catch {
      setUser(null);
      setVaultState("UNAUTHENTICATED");
    }
  }, [keyring]);

  useEffect(() => {
    const pathname =
      typeof window !== "undefined" ? window.location.pathname : "/";
    const isPublicOrAuthRoute =
      pathname === "/" ||
      pathname.startsWith("/auth/") ||
      pathname.startsWith("/verify") ||
      pathname.startsWith("/portal/");
    const timer = setTimeout(() => {
      if (isPublicOrAuthRoute) {
        setVaultState("UNAUTHENTICATED");
      } else {
        void refreshSession();
      }
    }, 0);
    return () => clearTimeout(timer);
  }, [refreshSession]);

  // Idle auto-lock countdown
  useEffect(() => {
    if (vaultState !== "UNLOCKED") return;
    const interval = setInterval(() => {
      setAutoLockSecondsRemaining((prev) => {
        if (prev === null) return DEFAULT_AUTOLOCK_SECONDS;
        if (prev <= 1) {
          lockVault();
          return null;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(interval);
  }, [vaultState, lockVault]);

  // Reset idle timer on user activity
  useEffect(() => {
    if (vaultState !== "UNLOCKED") return;
    const resetTimer = () => {
      setAutoLockSecondsRemaining(DEFAULT_AUTOLOCK_SECONDS);
    };
    window.addEventListener("pointerdown", resetTimer, { passive: true });
    window.addEventListener("keydown", resetTimer, { passive: true });
    return () => {
      window.removeEventListener("pointerdown", resetTimer);
      window.removeEventListener("keydown", resetTimer);
    };
  }, [vaultState]);

  const unlockWithPassphrase = useCallback(async (passphrase: string) => {
    const res = await fetch("/api/v1/vault/bundle", {
      method: "GET",
      credentials: "include",
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error("Unable to fetch encrypted vault bundle.");
    }
    const data = await res.json();

    if (data.publicKeyVersions) {
      setPublicKeyVersions(data.publicKeyVersions);
    }

    if (data.role === "OWNER" && data.ownerBundle) {
      const bundle = data.ownerBundle as OwnerVaultKeyBundle;
      const { vmk, keyring: unlocked } = await unlockOwnerVaultWithPassphrase({
        bundle,
        passphrase,
      });
      vmkRef.current = vmk;
      setKeyring(unlocked);
      setVaultState("UNLOCKED");
      setAutoLockSecondsRemaining(DEFAULT_AUTOLOCK_SECONDS);
      setUnlockModalOpen(false);
      return;
    }

    if (data.role === "STAFF_REVIEWER" && data.staffBundle) {
      const staffBundle = data.staffBundle as PersonalStaffVaultBundle;
      const { vmk, personalKeys } = await unlockPersonalStaffVault({
        bundle: staffBundle,
        passphrase,
      });
      if (!data.staffKeyGrant) {
        vmkRef.current = vmk;
        setVaultState("PENDING_KEY_GRANT");
        return;
      }
      const grant = data.staffKeyGrant as StaffKeyGrantEnvelope;
      const unlocked = await decryptStaffKeyGrant({
        grant,
        expectedFirmId: staffBundle.firmId,
        expectedStaffUserId: staffBundle.staffUserId,
        staffPersonalKeys: personalKeys,
      });
      vmkRef.current = vmk;
      setKeyring(unlocked);
      setVaultState("UNLOCKED");
      setAutoLockSecondsRemaining(DEFAULT_AUTOLOCK_SECONDS);
      setUnlockModalOpen(false);
      return;
    }

    throw new Error("Vault is not initialized for this account.");
  }, []);

  const unlockWithRecoveryMnemonic = useCallback(async (mnemonic: string) => {
    const res = await fetch("/api/v1/vault/bundle", {
      method: "GET",
      credentials: "include",
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error("Unable to fetch encrypted vault bundle.");
    }
    const data = await res.json();
    if (data.role !== "OWNER" || !data.ownerBundle) {
      throw new Error("Recovery mnemonic unlock is only available for Firm Owners.");
    }
    const bundle = data.ownerBundle as OwnerVaultKeyBundle;
    const { vmk, keyring: unlocked } =
      await unlockOwnerVaultWithRecoveryMnemonic({
        bundle,
        mnemonic,
      });
    vmkRef.current = vmk;
    setKeyring(unlocked);
    setVaultState("UNLOCKED");
    setAutoLockSecondsRemaining(DEFAULT_AUTOLOCK_SECONDS);
    setUnlockModalOpen(false);
  }, []);

  const logout = useCallback(async () => {
    lockVault();
    await fetch("/api/v1/auth/logout", {
      method: "POST",
      credentials: "include",
    }).catch(() => {});
    setUser(null);
    setVaultState("UNAUTHENTICATED");
  }, [lockVault]);

  const activePublicKey =
    publicKeyVersions.find((k) => k.status === "ACTIVE") ??
    publicKeyVersions[0] ??
    null;

  return (
    <VaultContext.Provider
      value={{
        vaultState,
        user,
        keyring,
        publicKeyVersions,
        activePublicKey,
        autoLockSecondsRemaining,
        unlockModalOpen,
        setUnlockModalOpen,
        refreshSession,
        unlockWithPassphrase,
        unlockWithRecoveryMnemonic,
        lockVault,
        logout,
      }}
    >
      {children}
    </VaultContext.Provider>
  );
}

export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) {
    throw new Error("useVault must be used within a VaultProvider");
  }
  return ctx;
}
