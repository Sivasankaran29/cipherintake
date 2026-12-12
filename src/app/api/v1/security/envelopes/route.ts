import type { NextRequest } from 'next/server';
import { requestsRepo, submissionsRepo } from '@/lib/db';
import type { DocumentRequest } from '@/lib/db/types';
import { jsonError, jsonOk, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { db, workspace } = auth;
  const requestIdParam = req.nextUrl.searchParams.get('requestId')?.trim();

  let targetRequests: DocumentRequest[];
  if (requestIdParam) {
    const single = await requestsRepo.findRequestByIdInWorkspace(
      db,
      workspace.id,
      requestIdParam,
    );
    if (!single) {
      return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
    }
    targetRequests = [single];
  } else {
    const list = await requestsRepo.listWorkspaceRequests(db, {
      workspaceId: workspace.id,
      page: 1,
      limit: 10,
    });
    targetRequests = list.items;
  }

  const requestsSummary = await Promise.all(
    targetRequests.map(async (r) => {
      const subs = await submissionsRepo.listSubmissionsForRequest(db, r.id);
      return {
        requestId: r.id,
        status: r.status,
        firmKeyVersion: r.firmKeyVersion,
        firmKeyFingerprint: r.firmKeyFingerprint,
        capabilityTokenHashPrefix: r.capabilityTokenHash
          ? `${r.capabilityTokenHash.slice(0, 16)}...`
          : null,
        passcodeRequired: r.passcodeRequired,
        encryptedRequestMetadataPresent: r.encryptedRequestMetadata !== null,
        requestManifestSignatureAlg: r.requestManifestSignature.alg,
        submissionCount: subs.length,
        createdAt: r.createdAt,
      };
    }),
  );

  const sampleReq = targetRequests[0] ?? null;
  const sampleSubs = sampleReq
    ? await submissionsRepo.listSubmissionsForRequest(db, sampleReq.id)
    : [];
  const sampleSub = sampleSubs[0] ?? null;

  const rawDbProjectionSample = sampleReq
    ? {
        documentRequestRow: {
          id: sampleReq.id,
          workspaceId: sampleReq.workspaceId,
          status: sampleReq.status,
          capabilityTokenHash: sampleReq.capabilityTokenHash,
          passcodeHash: sampleReq.passcodeHash ? '[ARGON2ID_PHC_DIGEST_REDACTED]' : null,
          encryptedRequestMetadata: sampleReq.encryptedRequestMetadata
            ? {
                version: sampleReq.encryptedRequestMetadata.version,
                scope: sampleReq.encryptedRequestMetadata.scope,
                kemAlg: sampleReq.encryptedRequestMetadata.kemAlg,
                aeadAlg: sampleReq.encryptedRequestMetadata.aeadAlg,
                payloadIvB64: sampleReq.encryptedRequestMetadata.payloadIvB64,
                payloadCtB64Preview: `${sampleReq.encryptedRequestMetadata.payloadCtB64.slice(0, 48)}...`,
              }
            : null,
          requestManifestSignatureAlg: sampleReq.requestManifestSignature.alg,
          itemRulesHash: sampleReq.requestManifestSignature.payload.itemRulesHash,
        },
        submissionRow: sampleSub
          ? {
              id: sampleSub.id,
              requestId: sampleSub.requestId,
              itemId: sampleSub.itemId,
              storageObjectKey: sampleSub.storageObjectKey,
              encryptedBytes: sampleSub.encryptedBytes,
              ciphertextSha256: sampleSub.ciphertextSha256,
              metadataSha256: sampleSub.metadataSha256,
              saltedPlaintextCommitment: sampleSub.saltedPlaintextCommitment,
              encryptedItemMetadata: sampleSub.encryptedItemMetadata
                ? {
                    version: sampleSub.encryptedItemMetadata.version,
                    scope: sampleSub.encryptedItemMetadata.scope,
                    kemAlg: sampleSub.encryptedItemMetadata.kemAlg,
                    aeadAlg: sampleSub.encryptedItemMetadata.aeadAlg,
                    payloadIvB64: sampleSub.encryptedItemMetadata.payloadIvB64,
                    payloadCtB64Preview: `${sampleSub.encryptedItemMetadata.payloadCtB64.slice(0, 48)}...`,
                  }
                : null,
            }
          : null,
      }
    : null;

  return jsonOk({
    requestsSummary,
    rawDbProjectionSample,
  });
}
