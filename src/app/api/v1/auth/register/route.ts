import { randomBytes } from 'node:crypto';
import {
  auditRepo,
  getDb,
  usersRepo,
  workspacesRepo,
} from '@/lib/db';
import {
  assertSameOrigin,
  checkRateLimit,
  createAndAttachSessionCookie,
  getClientIp,
  hashPasswordArgon2id,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  registerSchema,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

function buildWorkspaceSlug(firmName: string): string {
  const base = firmName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  const suffix = randomBytes(3).toString('hex');
  return `${base || 'firm'}-${suffix}`;
}

export async function POST(req: Request) {
  try {
  const csrfError = assertSameOrigin(req);
  if (csrfError) {
    return csrfError;
  }

  const db = await getDb();
  const ip = getClientIp(req);
  const rl = await checkRateLimit(db, {
    key: `register:${ip}`,
    maxAttempts: 10,
    windowSec: 3600,
    lockoutSec: 3600,
  });
  if (!rl.allowed) {
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many registration attempts. Please try again later.',
      { retryAfterSec: rl.retryAfterSec },
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const parsed = await parseJsonBody(req, registerSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { firmName, fullName, email, authPassword } = parsed.data;
  const existing = await usersRepo.findUserByEmail(db, email);
  if (existing) {
    return jsonError(
      409,
      'EMAIL_ALREADY_EXISTS',
      'An account with this email address already exists.',
    );
  }

  const passwordHash = await hashPasswordArgon2id(authPassword);
  let slug = buildWorkspaceSlug(firmName);
  if (await workspacesRepo.findWorkspaceBySlug(db, slug)) {
    slug = buildWorkspaceSlug(firmName);
  }

  const { workspace, user } = await db.transaction(async (tx) => {
    const ws = await workspacesRepo.createWorkspace(tx, {
      name: firmName,
      slug,
    });
    const owner = await usersRepo.createUser(tx, {
      workspaceId: ws.id,
      email,
      fullName,
      role: 'OWNER',
      passwordHash,
      vaultKeyStatus: 'UNINITIALIZED',
    });
    await auditRepo.initAuditHead(tx, ws.id);
    await recordAuditEventInTx(tx, {
      workspaceId: ws.id,
      eventType: 'GENESIS',
      actorType: 'OWNER',
      actorId: owner.id,
      payload: {
        workspaceSlug: ws.slug,
        ownerUserId: owner.id,
      },
    });
    return { workspace: ws, user: owner };
  });

  const res = jsonOk(
    {
      user: usersRepo.toPublicUser(user),
      workspace,
    },
    201,
  );
  await createAndAttachSessionCookie(db, res, {
    userId: user.id,
    workspaceId: workspace.id,
    req,
  });

  return res;
  } catch (err) {
    console.error('[auth/register] Unhandled error:', err);
    return jsonError(
      500,
      'INTERNAL_ERROR',
      err instanceof Error ? err.message : 'Registration failed.',
    );
  }
}
