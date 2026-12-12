import type { NextRequest } from 'next/server';
import { NextResponse } from 'next/server';
import { requestsRepo, submissionsRepo } from '@/lib/db';
import { getStorageAdapter, jsonError, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string; subId: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { id, subId } = await context.params;
  const { db, workspace } = auth;

  const request = await requestsRepo.findRequestByIdInWorkspace(db, workspace.id, id);
  if (!request) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }

  const submission = await submissionsRepo.findSubmissionByIdForRequest(db, id, subId);
  if (!submission) {
    return jsonError(404, 'SUBMISSION_NOT_FOUND', 'Submission not found.');
  }

  if (
    request.status === 'PURGED' ||
    submission.purgedAt !== null ||
    !submission.storageObjectKey
  ) {
    return jsonError(
      410,
      'SUBMISSION_PURGED',
      'Encrypted submission blob has been cryptographically purged.',
    );
  }

  const bytes = await getStorageAdapter().getEncryptedBlob(submission.storageObjectKey);
  if (!bytes) {
    return jsonError(
      404,
      'BLOB_NOT_FOUND',
      'Encrypted blob not found in object storage.',
    );
  }

  return new NextResponse(Buffer.from(bytes), {
    status: 200,
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(bytes.byteLength),
      'Cache-Control': 'no-store',
    },
  });
}
