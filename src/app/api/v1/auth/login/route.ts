import {
  getDb,
  usersRepo,
  vaultsRepo,
  workspacesRepo,
} from '@/lib/db';
import {
  assertSameOrigin,
  checkRateLimit,
  maybeAlertLowPosture,
  createAndAttachSessionCookie,
  getClientIp,
  jsonError,
  jsonOk,
  loginSchema,
  parseJsonBody,
  resetRateLimitBucket,
  toOwnerVaultBundle,
  toPersonalStaffVaultBundle,
  verifyPasswordArgon2id,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const csrfError = assertSameOrigin(req);
  if (csrfError) {
    return csrfError;
  }

  const parsed = await parseJsonBody(req, loginSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { email, authPassword } = parsed.data;
  const db = await getDb();
  const ip = getClientIp(req);
  // Lockout is keyed on the account (not the IP) so rotating X-Forwarded-For
  // cannot reset it; a looser per-IP bucket throttles stuffing across accounts.
  const rateKey = `login:acct:${email}`;
  const ipKey = `login:ip:${ip}`;

  const rl = await checkRateLimit(db, {
    key: rateKey,
    maxAttempts: 5,
    windowSec: 15 * 60,
    lockoutSec: 15 * 60,
  });
  const rlIp = rl.allowed
    ? await checkRateLimit(db, {
        key: ipKey,
        maxAttempts: 30,
        windowSec: 15 * 60,
        lockoutSec: 15 * 60,
      })
    : rl;
  if (!rl.allowed || !rlIp.allowed) {
    // Fire-and-forget: a lockout can drop the score; alert the workspace owner channel.
    const locked = await usersRepo.findUserByEmail(db, email);
    if (locked) void maybeAlertLowPosture(db, locked.workspaceId);
    const blocked = !rl.allowed ? rl : rlIp;
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many failed sign-in attempts. Please try again later.',
      { retryAfterSec: blocked.retryAfterSec, lockedUntil: blocked.lockedUntil },
      { 'Retry-After': String(blocked.retryAfterSec) },
    );
  }

  const user = await usersRepo.findUserByEmail(db, email);
  if (!user || user.status !== 'ACTIVE') {
    return jsonError(401, 'INVALID_CREDENTIALS', 'Invalid email or password.');
  }

  const validPassword = await verifyPasswordArgon2id(authPassword, user.passwordHash);
  if (!validPassword) {
    return jsonError(401, 'INVALID_CREDENTIALS', 'Invalid email or password.');
  }

  const workspace = await workspacesRepo.findWorkspaceById(db, user.workspaceId);
  if (!workspace) {
    return jsonError(401, 'INVALID_CREDENTIALS', 'Invalid email or password.');
  }

  await resetRateLimitBucket(db, rateKey);

  const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  const personalVaultRow =
    user.role === 'STAFF_REVIEWER'
      ? await vaultsRepo.findStaffPersonalVaultByUserId(db, user.id)
      : null;
  const activeGrantRow =
    user.role === 'STAFF_REVIEWER'
      ? await vaultsRepo.findActiveStaffKeyGrant(db, workspace.id, user.id)
      : null;

  const res = jsonOk({
    user: usersRepo.toPublicUser(user),
    workspace,
    vaultBundle:
      firmVault && user.role === 'OWNER' ? toOwnerVaultBundle(firmVault) : null,
    personalVault: personalVaultRow
      ? toPersonalStaffVaultBundle(personalVaultRow)
      : null,
    staffGrant: activeGrantRow ? activeGrantRow.grantEnvelope : null,
    firmPublicKeys: firmVault?.publicKeyVersions ?? [],
  });

  await createAndAttachSessionCookie(db, res, {
    userId: user.id,
    workspaceId: workspace.id,
    req,
  });

  return res;
}
