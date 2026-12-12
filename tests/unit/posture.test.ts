import { describe, expect, it } from 'vitest';
import { computePosture } from '@/lib/server/posture';

const clean = {
  auditChainValid: true, activeStaff: 3, staffPendingKeyGrant: 0,
  revokedStaffWithActiveGrant: 0, recentLockouts24h: 0, vaultInitialized: true,
};

describe('computePosture', () => {
  it('scores a clean workspace 100/A', () => {
    expect(computePosture(clean)).toEqual({ score: 100, grade: 'A', findings: [] });
  });
  it('fails hard on a broken audit chain', () => {
    const r = computePosture({ ...clean, auditChainValid: false });
    expect(r.score).toBe(50);
    expect(r.grade).toBe('F');
    expect(r.findings[0]?.severity).toBe('critical');
  });
  it('flags revoked staff holding grants and lockout spikes', () => {
    const r = computePosture({ ...clean, revokedStaffWithActiveGrant: 1, recentLockouts24h: 7 });
    expect(r.score).toBe(60);
    expect(r.findings.map((f) => f.id)).toEqual(['revoked_staff_grant', 'lockout_spike']);
  });
  it('never goes below zero', () => {
    const r = computePosture({ ...clean, vaultInitialized: false, auditChainValid: false, revokedStaffWithActiveGrant: 2 });
    expect(r.score).toBe(0);
  });
});

import { shouldAlert } from '@/lib/server/posture-alert';

describe('shouldAlert', () => {
  const cfg = { minScore: 80, cooldownMs: 1000 };
  const bad = computePosture({ auditChainValid: false, activeStaff: 0, staffPendingKeyGrant: 0,
    revokedStaffWithActiveGrant: 0, recentLockouts24h: 0, vaultInitialized: true });
  const good = computePosture({ auditChainValid: true, activeStaff: 0, staffPendingKeyGrant: 0,
    revokedStaffWithActiveGrant: 0, recentLockouts24h: 0, vaultInitialized: true });
  it('stays quiet above the threshold', () => expect(shouldAlert(good, undefined, 0, cfg)).toBe(false));
  it('alerts the first time below it', () => expect(shouldAlert(bad, undefined, 0, cfg)).toBe(true));
  it('dedupes within the cooldown, re-alerts after', () => {
    const prev = { at: 0, fingerprint: 'audit_chain_broken' };
    expect(shouldAlert(bad, prev, 500, cfg)).toBe(false);
    expect(shouldAlert(bad, prev, 1500, cfg)).toBe(true);
  });
  it('re-alerts immediately when findings change', () =>
    expect(shouldAlert(bad, { at: 0, fingerprint: 'other' }, 10, cfg)).toBe(true));
});
