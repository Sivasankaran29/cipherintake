import type { NextRequest } from 'next/server';
import {
  base64ToBytes,
  verifyRequestManifest,
  type RequestManifestSignature,
} from '@/lib/crypto';
import { requestsRepo, sessionsRepo, vaultsRepo } from '@/lib/db';
import {
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  rotateRequestLinkSchema,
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
  const parsed = await parseJsonBody(req, rotateRequestLinkSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const existing = await requestsRepo.findRequestByIdInWorkspace(db, workspace.id, id);
  if (!existing) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }
  if (existing.status === 'PURGED' || existing.status === 'REVOKED') {
    return jsonError(
      409,
      'REQUEST_TERMINAL_STATUS',
      `Cannot rotate link for request in ${existing.status} status.`,
    );
  }

  const { newCapabilityTokenHash, newEncryptedRequestMetadata, newManifestSignature } =
    parsed.data;

  const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  if (!firmVault) {
    return jsonError(409, 'VAULT_NOT_INITIALIZED', 'Workspace vault is not initialized.');
  }

  const targetKeyVersion =
    newManifestSignature.firmKeyVersion ?? newManifestSignature.payload.firmKeyVersion;
  const targetKeyFp =
    newManifestSignature.firmKeyFingerprint ??
    newManifestSignature.payload.firmKeyFingerprint;

  const keyVer = firmVault.publicKeyVersions.find(
    (v) =>
      v.keyVersion === targetKeyVersion &&
      v.firmKeyFingerprint === targetKeyFp &&
      v.status !== 'REVOKED',
  );
  if (!keyVer) {
    return jsonError(
      400,
      'INVALID_FIRM_KEY_VERSION',
      'Manifest keyVersion/fingerprint does not match an authorized workspace key.',
    );
  }

  if (
    newEncryptedRequestMetadata.requestId !== id ||
    newEncryptedRequestMetadata.firmKeyFingerprint !== targetKeyFp
  ) {
    return jsonError(
      400,
      'METADATA_CONTEXT_MISMATCH',
      'newEncryptedRequestMetadata requestId or firmKeyFingerprint mismatch.',
    );
  }

  const items = await requestsRepo.listRequestItems(db, id);
  const normalizedManifest: RequestManifestSignature = {
    ...newManifestSignature,
    firmKeyVersion: targetKeyVersion,
    firmKeyFingerprint: targetKeyFp,
  };

  const manifestCheck = verifyRequestManifest({
    manifest: normalizedManifest,
    expectedRequestId: id,
    expectedFirmId: workspace.id,
    expectedFirmKeyVersion: targetKeyVersion,
    expectedFirmKeyFingerprint: targetKeyFp,
    expectedCapabilityTokenHash: newCapabilityTokenHash,
    expectedExpiresAt: existing.expiresAt,
    expectedItems: items.map((it) => ({
      itemId: it.id,
      sortOrder: it.sortOrder,
      required: it.required,
      allowMultipleFiles: it.allowMultipleFiles,
      acceptedFormats: it.acceptedFormats,
      maxFileSizeMb: it.maxFileSizeMb,
      pdfMinPages: it.pdfMinPages,
      pdfMaxPages: it.pdfMaxPages,
      imageMinWidthPx: it.imageMinWidthPx,
      imageMinHeightPx: it.imageMinHeightPx,
    })),
    pkMldsa65: base64ToBytes(keyVer.mldsa65PkB64),
    pkEd25519: base64ToBytes(keyVer.ed25519PkB64),
  });

  if (!manifestCheck.valid) {
    return jsonError(
      400,
      'INVALID_MANIFEST_SIGNATURE',
      manifestCheck.reason ?? 'Manifest hybrid signature verification failed.',
    );
  }

  const dupToken = await requestsRepo.findRequestByCapabilityTokenHash(
    db,
    newCapabilityTokenHash,
  );
  if (dupToken && dupToken.id !== id) {
    return jsonError(
      409,
      'DUPLICATE_TOKEN_HASH',
      'Capability token hash collides with another request.',
    );
  }

  const nowIso = new Date().toISOString();
  const updated = await db.transaction(async (tx) => {
    const next = await requestsRepo.rotateRequestLink(tx, {
      workspaceId: workspace.id,
      requestId: id,
      newCapabilityTokenHash,
      newEncryptedRequestMetadata,
      newManifestSignature,
      updatedAt: nowIso,
    });
    if (!next) {
      return null;
    }

    await sessionsRepo.revokePortalSessionsForRequest(tx, id, nowIso);

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'REQUEST_LINK_ROTATED',
      actorType: user.role,
      actorId: user.id,
      requestId: id,
      payload: {
        requestId: id,
        passcodeLockReset: true,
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
