import type { NextResponse } from 'next/server';
import {
  receiptsRepo,
  requestsRepo,
  submissionsRepo,
  vaultsRepo,
  workspacesRepo,
  type DbClient,
} from '@/lib/db';
import type { DocumentRequest, PublicKeyVersion, Workspace } from '@/lib/db/types';
import { jsonError, type ApiErrorBody } from './http';
import { sha256HexServer, timingSafeEqualHex } from './auth';
import { sanitizeSubmissionForPortal, toSignedReceiptEnvelope } from './serializers';

const TOKEN_FORMAT_REGEX = /^[A-Za-z0-9_-]{16,256}$/;
const UPLOAD_ALLOWED_STATUSES = new Set([
  'ACTIVE',
  'PARTIAL_SUBMISSION',
  'IN_REVIEW',
  'REVISION_REQUESTED',
]);

export type PortalResolveResult =
  | {
      ok: true;
      request: DocumentRequest;
      workspace: Workspace;
      allowUploads: boolean;
    }
  | {
      ok: false;
      response: NextResponse<ApiErrorBody>;
    };

export async function resolvePortalRequest(
  db: DbClient,
  rawToken: string,
): Promise<PortalResolveResult> {
  if (!TOKEN_FORMAT_REGEX.test(rawToken)) {
    return {
      ok: false,
      response: jsonError(404, 'PORTAL_NOT_FOUND', 'Document request portal not found.'),
    };
  }

  const tokenHash = sha256HexServer(rawToken);
  const request = await requestsRepo.findRequestByCapabilityTokenHash(db, tokenHash);
  if (
    !request ||
    !request.capabilityTokenHash ||
    !timingSafeEqualHex(tokenHash, request.capabilityTokenHash)
  ) {
    return {
      ok: false,
      response: jsonError(404, 'PORTAL_NOT_FOUND', 'Document request portal not found.'),
    };
  }

  if (request.status === 'PURGED') {
    return {
      ok: false,
      response: jsonError(
        410,
        'REQUEST_PURGED',
        'This document request has been cryptographically purged.',
      ),
    };
  }

  if (request.status === 'REVOKED') {
    return {
      ok: false,
      response: jsonError(
        410,
        'REQUEST_REVOKED',
        'This document request link has been revoked by the firm.',
      ),
    };
  }

  const nowIso = new Date().toISOString();
  const isReadOnlyTerminal =
    request.status === 'COMPLETED' || request.status === 'ARCHIVED';
  if (request.status === 'EXPIRED' || (!isReadOnlyTerminal && request.expiresAt <= nowIso)) {
    return {
      ok: false,
      response: jsonError(
        410,
        'REQUEST_EXPIRED',
        'This document request link has expired.',
      ),
    };
  }

  const workspace = await workspacesRepo.findWorkspaceById(db, request.workspaceId);
  if (!workspace) {
    return {
      ok: false,
      response: jsonError(404, 'PORTAL_NOT_FOUND', 'Workspace not found.'),
    };
  }

  return {
    ok: true,
    request,
    workspace,
    allowUploads: UPLOAD_ALLOWED_STATUSES.has(request.status),
  };
}

export async function buildPortalUnlockedData(
  db: DbClient,
  request: DocumentRequest,
  workspace: Workspace,
  allowUploads: boolean,
) {
  const [firmVault, items, submissions, receipts] = await Promise.all([
    vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id),
    requestsRepo.listRequestItems(db, request.id),
    submissionsRepo.listSubmissionsForRequest(db, request.id),
    receiptsRepo.listReceiptsForRequest(db, request.id),
  ]);

  const firmPublicKeys: PublicKeyVersion | null =
    firmVault?.publicKeyVersions.find(
      (v) => v.firmKeyFingerprint === request.firmKeyFingerprint,
    ) ?? null;

  return {
    passcodeRequired: request.passcodeRequired,
    unlocked: true as const,
    allowUploads,
    requestId: request.id,
    firmId: workspace.id,
    firmName: workspace.name,
    status: request.status,
    expiresAt: request.expiresAt,
    firmKeyVersion: request.firmKeyVersion,
    firmKeyFingerprint: request.firmKeyFingerprint,
    firmPublicKeys,
    encryptedRequestMetadata: request.encryptedRequestMetadata,
    requestManifestSignature: request.requestManifestSignature,
    items,
    submissions: submissions.map(sanitizeSubmissionForPortal),
    receipts: receipts.map(toSignedReceiptEnvelope),
  };
}
