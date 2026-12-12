import type { NextRequest } from 'next/server';
import { requestsRepo } from '@/lib/db';
import {
  hashPasswordArgon2id,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  resetPasscodeLockSchema,
  sanitizeRequestForFirm,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { id } = await context.params;
  const { db, user, workspace } = auth;

  const existing = await requestsRepo.findRequestByIdInWorkspace(db, workspace.id, id);
  if (!existing) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }
  if (existing.status === 'PURGED') {
    return jsonError(409, 'REQUEST_PURGED', 'Cannot reset passcode on a purged request.');
  }

  let newPasscode: string | undefined;
  const text = await req.text();
  if (text.trim().length > 0) {
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch {
      return jsonError(400, 'INVALID_JSON', 'Request body must be valid JSON.');
    }
    const res = resetPasscodeLockSchema.safeParse(raw);
    if (!res.success) {
      return jsonError(400, 'VALIDATION_ERROR', 'Validation failed.', res.error.issues);
    }
    newPasscode = res.data.newPasscode;
  }

  void parseJsonBody;

  const newPasscodeHash = newPasscode
    ? await hashPasswordArgon2id(newPasscode)
    : undefined;

  const nowIso = new Date().toISOString();
  const updated = await db.transaction(async (tx) => {
    const next = await requestsRepo.resetPasscodeLock(tx, {
      workspaceId: workspace.id,
      requestId: id,
      newPasscodeHash,
      updatedAt: nowIso,
    });
    if (!next) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'REQUEST_PASSCODE_LOCK_RESET',
      actorType: user.role,
      actorId: user.id,
      requestId: id,
      payload: {
        requestId: id,
        passcodeRotated: Boolean(newPasscode),
      },
      createdAt: nowIso,
    });

    return next;
  });

  if (!updated) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }

  return jsonOk({ request: sanitizeRequestForFirm(updated) });
}
