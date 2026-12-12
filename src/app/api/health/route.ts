import { getDb } from '@/lib/db';
import { getStorageAdapter, jsonOk } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET() {
  let dbOk = false;
  try {
    const db = await getDb();
    const dbHealth = await db.healthCheck();
    dbOk = dbHealth.ok;
  } catch {
    dbOk = false;
  }

  let storageOk = false;
  try {
    const storageHealth = await getStorageAdapter().healthCheck();
    storageOk = storageHealth.ok;
  } catch {
    storageOk = false;
  }

  const ok = dbOk && storageOk;
  return jsonOk(
    {
      status: ok ? 'ok' : 'degraded',
      db: dbOk ? 'connected' : 'error',
      storage: storageOk ? 'ok' : 'error',
      cryptoSuite: 'ML-KEM-768+X25519 / ML-DSA-65+Ed25519',
      uptimeSec: Math.floor(process.uptime()),
    },
    ok ? 200 : 503,
  );
}
