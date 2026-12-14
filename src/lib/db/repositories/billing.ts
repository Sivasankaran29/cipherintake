import type { DbExecutor } from '../client';
import { asInt, asIso, asNullableIso, nowIso, prefixedUlid } from './helpers';
import { FREE_STORAGE_BYTES, PRO_PERIOD_DAYS, getPlans, type PlanId } from '../../billing';

export interface PaymentRequest {
  id: string;
  workspaceId: string;
  plan: 'PRO';
  amountInr: number;
  method: string;
  payerReference: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  createdAt: string;
  reviewedAt: string | null;
}

export interface WorkspaceQuota {
  plan: PlanId;
  expiresAt: string | null;
  limitBytes: number;
  usedBytes: number;
}

function mapPayment(row: Record<string, unknown>): PaymentRequest {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    plan: 'PRO',
    amountInr: asInt(row.amount_inr),
    method: String(row.method),
    payerReference: String(row.payer_reference),
    status: String(row.status) as PaymentRequest['status'],
    createdAt: asIso(row.created_at),
    reviewedAt: asNullableIso(row.reviewed_at),
  };
}

export async function getWorkspaceQuota(db: DbExecutor, workspaceId: string): Promise<WorkspaceQuota> {
  const planRow = await db.queryOne<Record<string, unknown>>(
    'SELECT plan, expires_at FROM workspace_plans WHERE workspace_id = ?',
    [workspaceId],
  );
  const usedRow = await db.queryOne<Record<string, unknown>>(
    'SELECT COALESCE(SUM(encrypted_bytes), 0) AS used FROM submissions WHERE workspace_id = ? AND purged_at IS NULL',
    [workspaceId],
  );
  const expiresAt = planRow?.expires_at ? asIso(planRow.expires_at) : null;
  const proActive =
    planRow?.plan === 'PRO' && (!expiresAt || new Date(expiresAt).getTime() > Date.now());
  const plans = getPlans();
  const limitBytes = proActive ? plans.find((p) => p.id === 'PRO')!.storageBytes : FREE_STORAGE_BYTES;
  return {
    plan: proActive ? 'PRO' : 'FREE',
    expiresAt: proActive ? expiresAt : null,
    limitBytes,
    usedBytes: asInt(usedRow?.used ?? 0),
  };
}

export async function listPayments(db: DbExecutor, workspaceId: string): Promise<PaymentRequest[]> {
  const rows = await db.query<Record<string, unknown>>(
    'SELECT * FROM payment_requests WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 20',
    [workspaceId],
  );
  return rows.map(mapPayment);
}

export async function createPayment(
  db: DbExecutor,
  input: { workspaceId: string; amountInr: number; payerReference: string },
): Promise<PaymentRequest> {
  const id = prefixedUlid('pay');
  const createdAt = nowIso();
  await db.execute(
    `INSERT INTO payment_requests (id, workspace_id, plan, amount_inr, method, payer_reference, status, created_at)
     VALUES (?, ?, 'PRO', ?, 'UPI_GPAY', ?, 'PENDING', ?)`,
    [id, input.workspaceId, input.amountInr, input.payerReference, createdAt],
  );
  const row = await db.queryOne<Record<string, unknown>>('SELECT * FROM payment_requests WHERE id = ?', [id]);
  return mapPayment(row!);
}

export async function countPendingPayments(db: DbExecutor, workspaceId: string): Promise<number> {
  const row = await db.queryOne<Record<string, unknown>>(
    "SELECT COUNT(*) AS c FROM payment_requests WHERE workspace_id = ? AND status = 'PENDING'",
    [workspaceId],
  );
  return asInt(row?.c ?? 0);
}

export async function listPendingPaymentsAll(db: DbExecutor): Promise<(PaymentRequest & { workspaceName: string })[]> {
  const rows = await db.query<Record<string, unknown>>(
    `SELECT p.*, w.name AS workspace_name FROM payment_requests p
     JOIN workspaces w ON w.id = p.workspace_id
     WHERE p.status = 'PENDING' ORDER BY p.created_at ASC LIMIT 100`,
  );
  return rows.map((r) => ({ ...mapPayment(r), workspaceName: String(r.workspace_name) }));
}

/** Approve (activates / extends Pro by 30 days) or reject a payment. */
export async function reviewPayment(
  db: DbExecutor,
  paymentId: string,
  action: 'APPROVE' | 'REJECT',
): Promise<PaymentRequest | null> {
  const row = await db.queryOne<Record<string, unknown>>(
    "SELECT * FROM payment_requests WHERE id = ? AND status = 'PENDING'",
    [paymentId],
  );
  if (!row) return null;
  const now = nowIso();
  await db.execute('UPDATE payment_requests SET status = ?, reviewed_at = ? WHERE id = ?', [
    action === 'APPROVE' ? 'APPROVED' : 'REJECTED',
    now,
    paymentId,
  ]);
  if (action === 'APPROVE') {
    const workspaceId = String(row.workspace_id);
    const current = await db.queryOne<Record<string, unknown>>(
      'SELECT expires_at FROM workspace_plans WHERE workspace_id = ?',
      [workspaceId],
    );
    const curExp = current?.expires_at ? new Date(asIso(current.expires_at)).getTime() : 0;
    const base = Math.max(Date.now(), curExp);
    const expiresAt = new Date(base + PRO_PERIOD_DAYS * 86_400_000).toISOString();
    await db.execute('DELETE FROM workspace_plans WHERE workspace_id = ?', [workspaceId]);
    await db.execute(
      "INSERT INTO workspace_plans (workspace_id, plan, expires_at, updated_at) VALUES (?, 'PRO', ?, ?)",
      [workspaceId, expiresAt, now],
    );
  }
  const updated = await db.queryOne<Record<string, unknown>>('SELECT * FROM payment_requests WHERE id = ?', [paymentId]);
  return mapPayment(updated!);
}
