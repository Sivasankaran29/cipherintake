import { describe, expect, it } from 'vitest';
import { createDbClient } from '@/lib/db/client';
import { billingRepo, workspacesRepo } from '@/lib/db';

async function setup() {
  const db = await createDbClient({ driver: 'sqlite', sqlitePath: ':memory:', skipSeed: true });
  const ws = await workspacesRepo.createWorkspace(db, { name: 'Acme', slug: 'acme' });
  return { db, ws };
}

describe('billing quota', () => {
  it('starts on Free with 1 GB and no usage', async () => {
    const { db, ws } = await setup();
    const q = await billingRepo.getWorkspaceQuota(db, ws.id);
    expect(q.plan).toBe('FREE');
    expect(q.limitBytes).toBe(1024 ** 3);
    expect(q.usedBytes).toBe(0);
  });

  it('upgrades to Pro on approval, ignores rejected payments, and lapses on expiry', async () => {
    const { db, ws } = await setup();
    const rejected = await billingRepo.createPayment(db, { workspaceId: ws.id, amountInr: 1700, payerReference: 'REJ123456789' });
    await billingRepo.reviewPayment(db, rejected.id, 'REJECT');
    expect((await billingRepo.getWorkspaceQuota(db, ws.id)).plan).toBe('FREE');

    const pay = await billingRepo.createPayment(db, { workspaceId: ws.id, amountInr: 1700, payerReference: 'UTR123456789' });
    expect(await billingRepo.countPendingPayments(db, ws.id)).toBe(1);
    await billingRepo.reviewPayment(db, pay.id, 'APPROVE');
    const q = await billingRepo.getWorkspaceQuota(db, ws.id);
    expect(q.plan).toBe('PRO');
    expect(q.limitBytes).toBe(100 * 1024 ** 3);
    // cannot review twice
    expect(await billingRepo.reviewPayment(db, pay.id, 'APPROVE')).toBeNull();

    await db.execute("UPDATE workspace_plans SET expires_at = '2000-01-01T00:00:00.000Z' WHERE workspace_id = ?", [ws.id]);
    expect((await billingRepo.getWorkspaceQuota(db, ws.id)).plan).toBe('FREE');
  });
});
