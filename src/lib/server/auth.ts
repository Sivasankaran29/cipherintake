import {
  argon2,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import type { NextResponse } from 'next/server';
import {
  getDb,
  sessionsRepo,
  usersRepo,
  workspacesRepo,
  type DbClient,
} from '@/lib/db';
import type {
  PublicUser,
  Session,
  User,
  UserRole,
  Workspace,
} from '@/lib/db/types';
import { getAppOrigin, getClientIp, jsonError, type ApiErrorBody } from './http';

export const SESSION_COOKIE_NAME = 'ci_session';
export const PORTAL_COOKIE_NAME = 'ci_portal';
export const SESSION_TTL_SECONDS = 24 * 60 * 60; // 24 hours
export const PORTAL_SESSION_TTL_SECONDS = 15 * 60; // 15 minutes

const ARGON2_MEMORY_KIB = 65536;
const ARGON2_PASSES = 3;
const ARGON2_PARALLELISM = 1;
const ARGON2_TAG_LEN = 32;
const ARGON2_SALT_LEN = 16;

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function toUnpaddedBase64(buf: Uint8Array): string {
  return Buffer.from(buf).toString('base64').replace(/=+$/g, '');
}

function fromUnpaddedBase64(b64: string): Buffer {
  const pad = (4 - (b64.length % 4)) % 4;
  return Buffer.from(b64 + '='.repeat(pad), 'base64');
}

function runArgon2id(
  password: string,
  salt: Uint8Array,
  memory: number,
  passes: number,
  parallelism: number,
  tagLength: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    argon2(
      'argon2id',
      {
        message: Buffer.from(password, 'utf8'),
        nonce: salt,
        memory,
        passes,
        parallelism,
        tagLength,
      },
      (err, derivedKey) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(derivedKey);
      },
    );
  });
}

/**
 * Hashes a password or portal passcode using Node 24 native Argon2id
 * (`m=65536 KiB, t=3, p=1, tagLength=32, 16-byte CSPRNG salt`) in PHC format.
 */
export async function hashPasswordArgon2id(password: string): Promise<string> {
  const salt = randomBytes(ARGON2_SALT_LEN);
  const derived = await runArgon2id(
    password,
    salt,
    ARGON2_MEMORY_KIB,
    ARGON2_PASSES,
    ARGON2_PARALLELISM,
    ARGON2_TAG_LEN,
  );
  return `$argon2id$v=19$m=${ARGON2_MEMORY_KIB},t=${ARGON2_PASSES},p=${ARGON2_PARALLELISM}$${toUnpaddedBase64(salt)}$${toUnpaddedBase64(derived)}`;
}

/**
 * Verifies a password or portal passcode against an Argon2id PHC hash in constant time.
 */
export async function verifyPasswordArgon2id(
  password: string,
  phcHash: string,
): Promise<boolean> {
  if (!phcHash || typeof phcHash !== 'string') {
    return false;
  }

  const parts = phcHash.split('$');
  if (parts.length !== 6 || parts[0] !== '' || parts[1] !== 'argon2id') {
    return false;
  }

  const versionPart = parts[2];
  const paramsPart = parts[3];
  const saltB64 = parts[4];
  const tagB64 = parts[5];

  if (versionPart !== 'v=19' || !paramsPart || !saltB64 || !tagB64) {
    return false;
  }

  const paramMap = new Map<string, number>();
  for (const kv of paramsPart.split(',')) {
    const [k, v] = kv.split('=');
    if (!k || !v || !/^\d+$/.test(v)) {
      return false;
    }
    paramMap.set(k, Number.parseInt(v, 10));
  }

  const memory = paramMap.get('m');
  const passes = paramMap.get('t');
  const parallelism = paramMap.get('p');

  if (
    !memory ||
    !passes ||
    !parallelism ||
    memory < 8192 ||
    memory > 1_048_576 ||
    passes < 1 ||
    passes > 20 ||
    parallelism < 1 ||
    parallelism > 16
  ) {
    return false;
  }

  try {
    const salt = fromUnpaddedBase64(saltB64);
    const expectedTag = fromUnpaddedBase64(tagB64);
    if (salt.byteLength < 8 || expectedTag.byteLength < 16 || expectedTag.byteLength > 128) {
      return false;
    }

    const derived = await runArgon2id(
      password,
      salt,
      memory,
      passes,
      parallelism,
      expectedTag.byteLength,
    );

    if (derived.byteLength !== expectedTag.byteLength) {
      return false;
    }
    return timingSafeEqual(derived, expectedTag);
  } catch {
    return false;
  }
}

export function sha256HexServer(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0 || a.length % 2 !== 0) {
    return false;
  }
  if (!/^[0-9a-fA-F]+$/.test(a) || !/^[0-9a-fA-F]+$/.test(b)) {
    return false;
  }
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.byteLength !== bufB.byteLength) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function getServerEphemSecret(envKey: 'SESSION_HMAC_SECRET' | 'PORTAL_SESSION_SECRET'): string {
  const existing = process.env[envKey]?.trim();
  if (existing) {
    return existing;
  }
  const holder = globalThis as unknown as Record<string, string | undefined>;
  const cacheKey = `__cipherintake_${envKey}`;
  if (!holder[cacheKey]) {
    holder[cacheKey] = randomBytes(32).toString('hex');
  }
  return holder[cacheKey]!;
}

export function hashClientIp(ip: string): string {
  const secret = getServerEphemSecret('PORTAL_SESSION_SECRET');
  return createHmac('sha256', secret).update(ip).digest('hex');
}

export function generateOpaqueToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

export function parseCookieHeader(req: Request, name: string): string | null {
  const cookieHeader = req.headers.get('cookie');
  if (!cookieHeader) {
    return null;
  }
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const idx = pair.indexOf('=');
    if (idx === -1) {
      continue;
    }
    const key = pair.slice(0, idx).trim();
    if (key === name) {
      const rawVal = pair.slice(idx + 1).trim();
      try {
        return decodeURIComponent(rawVal);
      } catch {
        return rawVal;
      }
    }
  }
  return null;
}

export function isSecureCookie(req?: Request): boolean {
  if (process.env.NODE_ENV !== 'production') {
    return false;
  }
  if (process.env.APP_ORIGIN?.trim().startsWith('https://')) {
    return true;
  }
  if (req) {
    const xfProto = req.headers.get('x-forwarded-proto')?.split(',')[0]?.trim();
    if (xfProto === 'https' || req.url.startsWith('https://')) {
      return true;
    }
  }
  return false;
}

export async function createAndAttachSessionCookie(
  db: DbClient,
  res: NextResponse,
  params: { userId: string; workspaceId: string; req: Request },
): Promise<Session> {
  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256HexServer(rawToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  const userAgent = params.req.headers.get('user-agent')?.slice(0, 256) ?? null;

  const session = await sessionsRepo.createSession(db, {
    userId: params.userId,
    workspaceId: params.workspaceId,
    tokenHash,
    ipAddress: getClientIp(params.req),
    userAgent,
    expiresAt,
  });

  res.cookies.set(SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: isSecureCookie(params.req),
    path: '/',
    maxAge: SESSION_TTL_SECONDS,
  });

  return session;
}

export function clearSessionCookie(res: NextResponse, req?: Request): void {
  res.cookies.set(SESSION_COOKIE_NAME, '', {
    httpOnly: true,
    sameSite: 'strict',
    secure: isSecureCookie(req),
    path: '/',
    maxAge: 0,
  });
}

export async function createAndAttachPortalCookie(
  db: DbClient,
  res: NextResponse,
  params: { requestId: string; req: Request },
): Promise<void> {
  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256HexServer(rawToken);
  const expiresAt = new Date(Date.now() + PORTAL_SESSION_TTL_SECONDS * 1000).toISOString();

  await sessionsRepo.createPortalSession(db, {
    requestId: params.requestId,
    tokenHash,
    ipHash: hashClientIp(getClientIp(params.req)),
    expiresAt,
  });

  res.cookies.set(PORTAL_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: isSecureCookie(params.req),
    path: '/api/v1/portal',
    maxAge: PORTAL_SESSION_TTL_SECONDS,
  });
}

export async function verifyPortalCookie(
  db: DbClient,
  req: Request,
  requestId: string,
): Promise<boolean> {
  const rawToken = parseCookieHeader(req, PORTAL_COOKIE_NAME);
  if (!rawToken) {
    return false;
  }
  const tokenHash = sha256HexServer(rawToken);
  const session = await sessionsRepo.findActivePortalSession(db, requestId, tokenHash);
  return session !== null && timingSafeEqualHex(tokenHash, session.tokenHash);
}

/**
 * Origin / Referer CSRF defense on mutating HTTP requests (`POST`, `PUT`, `PATCH`, `DELETE`).
 * Validates `Origin` (or `Referer` if `Origin` absent) against `APP_ORIGIN` and the request host.
 */
export function assertSameOrigin(req: Request): NextResponse<ApiErrorBody> | null {
  if (!MUTATING_METHODS.has(req.method.toUpperCase())) {
    return null;
  }

  const originHeader = req.headers.get('origin');
  const refererHeader = req.headers.get('referer');

  if (!originHeader && !refererHeader) {
    return null;
  }

  const allowedOrigins = new Set<string>();
  const envOrigin = process.env.APP_ORIGIN?.trim();
  if (envOrigin) {
    try {
      allowedOrigins.add(new URL(envOrigin).origin);
    } catch {
      // ignore malformed env
    }
  }
  allowedOrigins.add(getAppOrigin(req));

  const hostHeader =
    req.headers.get('x-forwarded-host')?.split(',')[0]?.trim() ||
    req.headers.get('host')?.trim();
  if (hostHeader) {
    allowedOrigins.add(`http://${hostHeader}`);
    allowedOrigins.add(`https://${hostHeader}`);
  }

  const candidate = originHeader ?? refererHeader!;
  if (candidate === 'null') {
    return jsonError(403, 'CSRF_ORIGIN_MISMATCH', 'Cross-origin request rejected.');
  }

  try {
    const parsedOrigin = new URL(candidate).origin;
    if (!allowedOrigins.has(parsedOrigin)) {
      return jsonError(
        403,
        'CSRF_ORIGIN_MISMATCH',
        'Request Origin/Referer does not match allowed application origin.',
      );
    }
  } catch {
    return jsonError(403, 'CSRF_ORIGIN_MISMATCH', 'Malformed Origin or Referer header.');
  }

  return null;
}

export type AuthResult =
  | {
      ok: true;
      user: PublicUser;
      rawUser: User;
      workspace: Workspace;
      session: Session;
      db: DbClient;
    }
  | {
      ok: false;
      response: NextResponse<ApiErrorBody>;
    };

/**
 * Authenticates a Firm user via `ci_session` cookie, enforces CSRF Origin/Referer checks
 * on mutating requests, verifies active user status, and checks optional RBAC roles.
 */
export async function requireAuth(
  req: Request,
  options?: { roles?: UserRole[]; skipCsrf?: boolean },
): Promise<AuthResult> {
  if (!options?.skipCsrf) {
    const csrfError = assertSameOrigin(req);
    if (csrfError) {
      return { ok: false, response: csrfError };
    }
  }

  const rawToken = parseCookieHeader(req, SESSION_COOKIE_NAME);
  if (!rawToken) {
    return {
      ok: false,
      response: jsonError(401, 'UNAUTHORIZED', 'Authentication session required.'),
    };
  }

  const tokenHash = sha256HexServer(rawToken);
  const db = await getDb();
  const session = await sessionsRepo.findActiveSessionByTokenHash(db, tokenHash);
  if (!session || !timingSafeEqualHex(tokenHash, session.tokenHash)) {
    return {
      ok: false,
      response: jsonError(401, 'UNAUTHORIZED', 'Invalid or expired session.'),
    };
  }

  const rawUser = await usersRepo.findUserById(db, session.userId);
  if (!rawUser || rawUser.status !== 'ACTIVE') {
    return {
      ok: false,
      response: jsonError(401, 'UNAUTHORIZED', 'User account is inactive or revoked.'),
    };
  }

  const workspace = await workspacesRepo.findWorkspaceById(db, session.workspaceId);
  if (!workspace) {
    return {
      ok: false,
      response: jsonError(401, 'UNAUTHORIZED', 'Workspace not found.'),
    };
  }

  if (options?.roles && !options.roles.includes(rawUser.role)) {
    return {
      ok: false,
      response: jsonError(
        403,
        'FORBIDDEN',
        `Requires role: ${options.roles.join(' or ')}.`,
      ),
    };
  }

  return {
    ok: true,
    user: usersRepo.toPublicUser(rawUser),
    rawUser,
    workspace,
    session,
    db,
  };
}
