import type { NextRequest } from 'next/server';
import {
  base64ToBytes,
  verifyRequestManifest,
  type RequestManifestSignature,
} from '@/lib/crypto';
import { getDb, requestsRepo, vaultsRepo } from '@/lib/db';
import { REQUEST_STATUSES, type RequestStatus } from '@/lib/db/types';
import {
  computeNextReminderAt,
  createRequestSchema,
  hashPasswordArgon2id,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  sanitizeRequestForFirm,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

const MAX_EXPIRY_DAYS = 180;

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const rawStatus = req.nextUrl.searchParams.get('status')?.trim();
  let status: RequestStatus | undefined;
  if (rawStatus) {
    if (!REQUEST_STATUSES.includes(rawStatus as RequestStatus)) {
      return jsonError(400, 'INVALID_STATUS', 'Invalid request status filter.');
    }
    status = rawStatus as RequestStatus;
  }

  const pageParam = Number.parseInt(req.nextUrl.searchParams.get('page') ?? '1', 10);
  const limitParam = Number.parseInt(req.nextUrl.searchParams.get('limit') ?? '20', 10);
  const page = Number.isFinite(pageParam) && pageParam >= 1 ? pageParam : 1;
  const limit =
    Number.isFinite(limitParam) && limitParam >= 1 && limitParam <= 100
      ? limitParam
      : 20;

  const [list, kpis] = await Promise.all([
    requestsRepo.listWorkspaceRequests(auth.db, {
      workspaceId: auth.workspace.id,
      status,
      page,
      limit,
    }),
    requestsRepo.getWorkspaceRequestKpis(auth.db, auth.workspace.id),
  ]);

  return jsonOk({
    items: list.items.map(sanitizeRequestForFirm),
    total: list.total,
    kpis,
  });
}

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, createRequestSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const data = parsed.data;
  const { db, user, workspace } = auth;

  // Validate expiry date bounds (422)
  const now = new Date();
  const expiresMs = Date.parse(data.expiresAt);
  const maxExpiryMs = now.getTime() + MAX_EXPIRY_DAYS * 86_400_000;
  if (Number.isNaN(expiresMs) || expiresMs <= now.getTime() || expiresMs > maxExpiryMs) {
    return jsonError(
      422,
      'INVALID_EXPIRY_DATE',
      `expiresAt must be a valid future ISO timestamp within ${MAX_EXPIRY_DAYS} days.`,
    );
  }

  // Validate item rules & uniqueness (422)
  const seenItemIds = new Set<string>();
  const seenSortOrders = new Set<number>();
  for (const item of data.items) {
    if (seenItemIds.has(item.itemId)) {
      return jsonError(422, 'INVALID_ITEM_RULES', `Duplicate itemId: ${item.itemId}`);
    }
    seenItemIds.add(item.itemId);
    if (seenSortOrders.has(item.sortOrder)) {
      return jsonError(422, 'INVALID_ITEM_RULES', `Duplicate sortOrder: ${item.sortOrder}`);
    }
    seenSortOrders.add(item.sortOrder);
    if (
      item.pdfMinPages !== null &&
      item.pdfMinPages !== undefined &&
      item.pdfMaxPages !== null &&
      item.pdfMaxPages !== undefined &&
      item.pdfMinPages > item.pdfMaxPages
    ) {
      return jsonError(
        422,
        'INVALID_ITEM_RULES',
        `Item ${item.itemId}: pdfMinPages cannot exceed pdfMaxPages.`,
      );
    }
  }

  if (data.passcodeRequired && (!data.passcode || data.passcode.length < 4)) {
    return jsonError(
      400,
      'PASSCODE_REQUIRED',
      'A portal passcode (4..128 characters) is required when passcodeRequired is true.',
    );
  }

  if (
    data.encryptedRequestMetadata.requestId !== data.requestId ||
    data.encryptedRequestMetadata.firmKeyFingerprint !== data.firmKeyFingerprint
  ) {
    return jsonError(
      400,
      'METADATA_CONTEXT_MISMATCH',
      'encryptedRequestMetadata requestId or firmKeyFingerprint does not match request.',
    );
  }

  const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  if (!firmVault) {
    return jsonError(
      409,
      'VAULT_NOT_INITIALIZED',
      'Workspace PQC vault must be initialized before creating requests.',
    );
  }

  const keyVer = firmVault.publicKeyVersions.find(
    (v) =>
      v.keyVersion === data.firmKeyVersion &&
      v.firmKeyFingerprint === data.firmKeyFingerprint &&
      v.status === 'ACTIVE',
  );
  if (!keyVer) {
    return jsonError(
      400,
      'INVALID_FIRM_KEY_VERSION',
      'firmKeyVersion and firmKeyFingerprint do not match the workspace ACTIVE key version.',
    );
  }

  const normalizedManifest: RequestManifestSignature = {
    ...data.requestManifestSignature,
    firmKeyVersion:
      data.requestManifestSignature.firmKeyVersion ??
      data.requestManifestSignature.payload.firmKeyVersion,
    firmKeyFingerprint:
      data.requestManifestSignature.firmKeyFingerprint ??
      data.requestManifestSignature.payload.firmKeyFingerprint,
  };

  const manifestCheck = verifyRequestManifest({
    manifest: normalizedManifest,
    expectedRequestId: data.requestId,
    expectedFirmId: workspace.id,
    expectedFirmKeyVersion: data.firmKeyVersion,
    expectedFirmKeyFingerprint: data.firmKeyFingerprint,
    expectedCapabilityTokenHash: data.capabilityTokenHash,
    expectedExpiresAt: data.expiresAt,
    expectedItems: data.items,
    pkMldsa65: base64ToBytes(keyVer.mldsa65PkB64),
    pkEd25519: base64ToBytes(keyVer.ed25519PkB64),
  });

  if (!manifestCheck.valid) {
    return jsonError(
      400,
      'INVALID_MANIFEST_SIGNATURE',
      manifestCheck.reason ?? 'Request manifest hybrid signature verification failed.',
    );
  }

  const [dupId, dupToken] = await Promise.all([
    requestsRepo.findRequestById(db, data.requestId),
    requestsRepo.findRequestByCapabilityTokenHash(db, data.capabilityTokenHash),
  ]);
  if (dupId || dupToken) {
    return jsonError(
      409,
      'DUPLICATE_REQUEST',
      'A request with this requestId or capabilityTokenHash already exists.',
    );
  }

  const passcodeHash =
    data.passcodeRequired && data.passcode
      ? await hashPasswordArgon2id(data.passcode)
      : null;

  const nextReminderAt = computeNextReminderAt(
    data.reminderCadence,
    data.expiresAt,
    now,
  );
  const nowIso = now.toISOString();

  const created = await db.transaction(async (tx) => {
    const res = await requestsRepo.createRequestWithItems(tx, {
      id: data.requestId,
      workspaceId: workspace.id,
      createdByUserId: user.id,
      templateId: data.templateId ?? null,
      firmKeyVersion: data.firmKeyVersion,
      firmKeyFingerprint: data.firmKeyFingerprint,
      capabilityTokenHash: data.capabilityTokenHash,
      passcodeRequired: data.passcodeRequired,
      passcodeHash,
      encryptedRequestMetadata: data.encryptedRequestMetadata,
      requestManifestSignature: data.requestManifestSignature,
      status: 'ACTIVE',
      expiresAt: data.expiresAt,
      reminderCadence: data.reminderCadence,
      maxReminders: data.maxReminders ?? 5,
      nextReminderAt,
      items: data.items.map((item) => ({
        id: item.itemId,
        sortOrder: item.sortOrder,
        required: item.required,
        allowMultipleFiles: item.allowMultipleFiles,
        acceptedFormats: item.acceptedFormats,
        maxFileSizeMb: item.maxFileSizeMb,
        pdfMinPages: item.pdfMinPages ?? null,
        pdfMaxPages: item.pdfMaxPages ?? null,
        imageMinWidthPx: item.imageMinWidthPx ?? null,
        imageMinHeightPx: item.imageMinHeightPx ?? null,
      })),
      createdAt: nowIso,
    });

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'REQUEST_CREATED',
      actorType: user.role,
      actorId: user.id,
      requestId: res.request.id,
      payload: {
        requestId: res.request.id,
        firmKeyVersion: data.firmKeyVersion,
        firmKeyFingerprint: data.firmKeyFingerprint,
        itemCount: res.items.length,
        passcodeRequired: data.passcodeRequired,
        expiresAt: data.expiresAt,
      },
      createdAt: nowIso,
    });

    return res;
  });

  // Unused import guard: getDb is not directly needed since auth.db is used
  void getDb;

  return jsonOk(
    {
      request: sanitizeRequestForFirm(created.request),
      items: created.items,
    },
    201,
  );
}
