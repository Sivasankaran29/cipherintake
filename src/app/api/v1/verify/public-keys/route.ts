import type { NextRequest } from 'next/server';
import { getDb, vaultsRepo } from '@/lib/db';
import { HEX_64_REGEX, jsonError, jsonOk } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const fp = req.nextUrl.searchParams.get('fp')?.trim().toLowerCase() ?? '';
  if (!HEX_64_REGEX.test(fp)) {
    return jsonError(
      400,
      'INVALID_FINGERPRINT',
      'Query parameter "fp" must be a 64-character lowercase hexadecimal SHA-256 fingerprint.',
    );
  }

  const db = await getDb();
  const key = await vaultsRepo.findPublicKeyVersionByFingerprint(db, fp);
  if (!key) {
    return jsonError(
      404,
      'PUBLIC_KEY_NOT_FOUND',
      'No Firm hybrid public key found for this fingerprint.',
    );
  }

  return jsonOk({
    firmKeyFingerprint: key.firmKeyFingerprint,
    mlkem768PkB64: key.mlkem768PkB64,
    x25519PkB64: key.x25519PkB64,
    mldsa65PkB64: key.mldsa65PkB64,
    ed25519PkB64: key.ed25519PkB64,
  });
}
