export interface PostureInput {
  auditChainValid: boolean;
  activeStaff: number;
  staffPendingKeyGrant: number;
  revokedStaffWithActiveGrant: number;
  recentLockouts24h: number;
  vaultInitialized: boolean;
}

export interface PostureFinding {
  id: string;
  severity: 'critical' | 'warning' | 'info';
  message: string;
  penalty: number;
}

export interface PostureReport {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: PostureFinding[];
}

/** Pure scoring: 100 minus penalties, with a plain-language finding per penalty. */
export function computePosture(i: PostureInput): PostureReport {
  const findings: PostureFinding[] = [];
  const add = (f: PostureFinding) => findings.push(f);

  if (!i.vaultInitialized) {
    add({ id: 'vault_uninitialized', severity: 'critical', penalty: 40,
      message: 'Firm vault is not initialized; no client data can be protected.' });
  }
  if (!i.auditChainValid) {
    add({ id: 'audit_chain_broken', severity: 'critical', penalty: 50,
      message: 'Audit log hash chain failed verification; records may have been tampered with.' });
  }
  if (i.revokedStaffWithActiveGrant > 0) {
    add({ id: 'revoked_staff_grant', severity: 'critical', penalty: 30,
      message: `${i.revokedStaffWithActiveGrant} revoked staff member(s) still hold an active key grant. Rotate workspace keys.` });
  }
  if (i.staffPendingKeyGrant > 0) {
    add({ id: 'pending_grants', severity: 'warning', penalty: Math.min(10, 3 * i.staffPendingKeyGrant),
      message: `${i.staffPendingKeyGrant} staff member(s) are waiting for a key grant.` });
  }
  if (i.recentLockouts24h >= 5) {
    add({ id: 'lockout_spike', severity: 'warning', penalty: 10,
      message: `${i.recentLockouts24h} sign-in lockouts in 24h; possible credential-stuffing attempt.` });
  } else if (i.recentLockouts24h > 0) {
    add({ id: 'lockouts', severity: 'info', penalty: 2,
      message: `${i.recentLockouts24h} sign-in lockout(s) in the last 24h.` });
  }

  const score = Math.max(0, 100 - findings.reduce((s, f) => s + f.penalty, 0));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
  return { score, grade, findings };
}
