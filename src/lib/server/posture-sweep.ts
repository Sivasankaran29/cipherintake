import { getDb } from '@/lib/db';
import { maybeAlertLowPosture, readAlertConfig } from './posture-alert';

let running = false;

/** Evaluates every workspace and alerts on low scores. Returns counts; never throws. */
export async function runPostureSweep(): Promise<{ checked: number; alerted: number }> {
  if (running || !hasAlertChannel()) return { checked: 0, alerted: 0 };
  running = true;
  let checked = 0;
  let alerted = 0;
  try {
    const db = await getDb();
    const rows = await db.query<{ id: string }>(`SELECT id FROM workspaces`, []);
    for (const row of rows) {
      checked++;
      if (await maybeAlertLowPosture(db, String(row.id))) alerted++;
    }
  } catch {
    // swallow: a failed sweep must never crash the server
  } finally {
    running = false;
  }
  return { checked, alerted };
}

/** Starts the in-process timer (long-running Node deployments). Idempotent. */
export function startPostureSweepTimer(): void {
  const g = globalThis as { __postureSweepTimer?: NodeJS.Timeout };
  if (g.__postureSweepTimer || !hasAlertChannel()) return;
  const min = Number(process.env.POSTURE_CHECK_INTERVAL_MIN);
  const everyMs = (Number.isFinite(min) && min >= 1 ? min : 15) * 60_000;
  g.__postureSweepTimer = setInterval(() => void runPostureSweep(), everyMs);
  g.__postureSweepTimer.unref();
}

function hasAlertChannel(): boolean {
  const c = readAlertConfig();
  return Boolean(c.webhookUrl || (c.emailApiKey && c.emailFrom));
}
