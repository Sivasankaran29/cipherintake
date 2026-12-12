import { getAttestationPublicKeys, jsonOk } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET() {
  const keys = getAttestationPublicKeys();
  return jsonOk(keys);
}
