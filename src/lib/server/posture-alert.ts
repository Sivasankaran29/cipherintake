import { usersRepo, type DbExecutor } from '@/lib/db';
import type { PostureReport } from './posture';
import { evaluateWorkspacePosture } from './posture-service';

export interface AlertState {
  at: number;
  fingerprint: string;
}

export interface AlertConfig {
  webhookUrl: string | undefined;
  /** Resend-compatible HTTP email API (no SMTP dependency). */
  emailApiKey?: string | undefined;
  emailFrom?: string | undefined;
  minScore: number;
  cooldownMs: number;
}

export function readAlertConfig(env: NodeJS.ProcessEnv = process.env): AlertConfig {
  const min = Number(env.SECURITY_ALERT_MIN_SCORE);
  return {
    webhookUrl: env.SECURITY_ALERT_WEBHOOK_URL?.trim() || undefined,
    emailApiKey: env.RESEND_API_KEY?.trim() || undefined,
    emailFrom: env.ALERT_EMAIL_FROM?.trim() || undefined,
    minScore: Number.isFinite(min) && min > 0 ? min : 80,
    cooldownMs: 6 * 3600 * 1000,
  };
}

/** Pure decision: alert when below threshold and (new findings or cooldown elapsed). */
export function shouldAlert(
  report: PostureReport,
  prev: AlertState | undefined,
  now: number,
  cfg: Pick<AlertConfig, 'minScore' | 'cooldownMs'>,
): boolean {
  if (report.score >= cfg.minScore) return false;
  const fingerprint = report.findings.map((f) => f.id).sort().join(',');
  if (!prev) return true;
  return prev.fingerprint !== fingerprint || now - prev.at >= cfg.cooldownMs;
}

const lastAlert = new Map<string, AlertState>(); // per-process; fine for a cooldown

/** Zero-PII payload: opaque workspace id, score and finding text only. Never throws. */
export async function maybeAlertLowPosture(
  db: DbExecutor,
  workspaceId: string,
  report?: PostureReport,
  cfg: AlertConfig = readAlertConfig(),
): Promise<boolean> {
  try {
    const emailEnabled = Boolean(cfg.emailApiKey && cfg.emailFrom);
    if (!cfg.webhookUrl && !emailEnabled) return false;
    const r = report ?? (await evaluateWorkspacePosture(db, workspaceId));
    const now = Date.now();
    if (!shouldAlert(r, lastAlert.get(workspaceId), now, cfg)) return false;
    lastAlert.set(workspaceId, {
      at: now,
      fingerprint: r.findings.map((f) => f.id).sort().join(','),
    });
    const text = `CipherIntake security score ${r.score} (${r.grade}) for ${workspaceId}: ${r.findings
      .map((f) => f.message)
      .join(' | ')}`;
    let ok = false;
    if (cfg.webhookUrl) {
      const res = await fetch(cfg.webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, workspaceId, score: r.score, grade: r.grade, findings: r.findings }),
        signal: AbortSignal.timeout(5000),
      });
      ok = res.ok;
    }
    if (emailEnabled) {
      const owners = (await usersRepo.listWorkspaceUsers(db, workspaceId))
        .filter((u) => u.role === 'OWNER' && u.status === 'ACTIVE')
        .map((u) => u.email);
      if (owners.length) {
        const res = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cfg.emailApiKey}` },
          body: JSON.stringify({
            from: cfg.emailFrom,
            to: owners,
            subject: `CipherIntake security score ${r.score} (${r.grade})`,
            text: r.findings.map((f) => `[${f.severity}] ${f.message}`).join('\n'),
          }),
          signal: AbortSignal.timeout(5000),
        });
        ok = ok || res.ok;
      }
    }
    return ok;
  } catch {
    return false;
  }
}
