import {
  remindersRepo,
  requestsRepo,
  workspacesRepo,
  type DbClient,
} from '@/lib/db';
import type {
  DocumentRequest,
  ReminderCadence,
  ReminderLog,
  ReminderPayloadPreview,
  Workspace,
} from '@/lib/db/types';
import { recordAuditEventInTx } from './audit-service';

const ELIGIBLE_REMINDER_STATUSES = new Set([
  'ACTIVE',
  'PARTIAL_SUBMISSION',
  'REVISION_REQUESTED',
]);

const TWELVE_HOURS_MS = 12 * 60 * 60 * 1000;

/**
 * Computes the next scheduled reminder timestamp in ISO-8601 UTC,
 * or `null` if cadence is OFF or the next fire time is past `expiresAt`.
 */
export function computeNextReminderAt(
  cadence: ReminderCadence,
  expiresAtIso: string,
  now: Date = new Date(),
): string | null {
  if (cadence === 'OFF') {
    return null;
  }

  const expiresMs = new Date(expiresAtIso).getTime();
  const nowMs = now.getTime();
  if (Number.isNaN(expiresMs) || expiresMs <= nowMs) {
    return null;
  }

  let candidateMs: number;
  switch (cadence) {
    case 'GENTLE_3D':
      candidateMs = nowMs + 3 * 24 * 60 * 60 * 1000;
      break;
    case 'STANDARD_2D':
      candidateMs = nowMs + 2 * 24 * 60 * 60 * 1000;
      break;
    case 'URGENT_24H':
      candidateMs = nowMs + 24 * 60 * 60 * 1000;
      break;
    case 'EXPIRY_MINUS_24H':
      candidateMs = expiresMs - 24 * 60 * 60 * 1000;
      if (candidateMs <= nowMs) {
        return null;
      }
      break;
  }

  if (candidateMs >= expiresMs) {
    return null;
  }

  return new Date(candidateMs).toISOString();
}

export function buildZeroPiiReminderPreview(
  workspace: Workspace,
  request: DocumentRequest,
  pendingCount: number,
): ReminderPayloadPreview {
  return {
    firmName: workspace.name,
    requestId: request.id,
    expiresAt: request.expiresAt,
    pendingCount,
    cadence: request.reminderCadence,
  };
}

export type TriggerManualReminderResult =
  | { ok: true; reminderLog: ReminderLog }
  | { ok: false; status: number; code: string; message: string; retryAfterSec?: number };

export async function triggerManualReminder(
  db: DbClient,
  params: {
    requestId: string;
    workspaceId: string;
    userId: string;
    actorType: 'OWNER' | 'STAFF_REVIEWER';
  },
): Promise<TriggerManualReminderResult> {
  const now = new Date();
  const nowIso = now.toISOString();

  const workspace = await workspacesRepo.findWorkspaceById(db, params.workspaceId);
  const request = await requestsRepo.findRequestByIdInWorkspace(
    db,
    params.workspaceId,
    params.requestId,
  );

  if (!workspace || !request) {
    return {
      ok: false,
      status: 404,
      code: 'REQUEST_NOT_FOUND',
      message: 'Document request not found.',
    };
  }

  if (!ELIGIBLE_REMINDER_STATUSES.has(request.status) || request.expiresAt <= nowIso) {
    return {
      ok: false,
      status: 409,
      code: 'REMINDER_NOT_ELIGIBLE',
      message: 'Reminders can only be sent for active, unexpired requests.',
    };
  }

  const isDemoMode = process.env.DEMO_MODE === 'true';
  if (!isDemoMode) {
    const latest = await remindersRepo.findLatestReminderForRequest(db, request.id);
    if (latest) {
      const elapsedMs = now.getTime() - new Date(latest.dispatchedAt).getTime();
      if (elapsedMs < TWELVE_HOURS_MS) {
        const retryAfterSec = Math.ceil((TWELVE_HOURS_MS - elapsedMs) / 1000);
        return {
          ok: false,
          status: 429,
          code: 'REMINDER_COOLDOWN',
          message: 'Manual reminders are limited to once every 12 hours.',
          retryAfterSec,
        };
      }
    }
  }

  const items = await requestsRepo.listRequestItems(db, request.id);
  const pendingCount = items.filter((i) =>
    i.status === 'PENDING_UPLOAD' ||
    i.status === 'REJECTED' ||
    i.status === 'REVISION_REQUESTED',
  ).length;

  const payloadPreview = buildZeroPiiReminderPreview(workspace, request, pendingCount);
  const nextReminderAt =
    request.remindersSent + 1 >= request.maxReminders
      ? null
      : computeNextReminderAt(request.reminderCadence, request.expiresAt, now);

  const reminderLog = await db.transaction(async (tx) => {
    const log = await remindersRepo.createReminderLog(tx, {
      workspaceId: workspace.id,
      requestId: request.id,
      channel: 'EMAIL_SIMULATION',
      triggerType: 'MANUAL',
      deliveryStatus: 'SIMULATED',
      payloadPreview,
      dispatchedAt: nowIso,
    });

    await requestsRepo.markReminderSent(tx, {
      requestId: request.id,
      nextReminderAt,
      updatedAt: nowIso,
    });

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'REMINDER_DISPATCHED',
      actorType: params.actorType,
      actorId: params.userId,
      requestId: request.id,
      payload: {
        reminderLogId: log.id,
        triggerType: 'MANUAL',
        channel: 'EMAIL_SIMULATION',
        cadence: request.reminderCadence,
        pendingCount,
      },
      createdAt: nowIso,
    });

    return log;
  });

  return { ok: true, reminderLog };
}

export async function evaluateAndDispatchDueReminders(
  db: DbClient,
  workspaceId?: string,
  actor: { userId: string; actorType: 'OWNER' | 'STAFF_REVIEWER' | 'SYSTEM' } = {
    userId: 'system',
    actorType: 'SYSTEM',
  },
): Promise<{ dispatchedCount: number; logs: ReminderLog[] }> {
  const now = new Date();
  const nowIso = now.toISOString();
  const dueRequests = await requestsRepo.listDueReminderRequests(db, nowIso);
  const filtered = workspaceId
    ? dueRequests.filter((r) => r.workspaceId === workspaceId)
    : dueRequests;

  const logs: ReminderLog[] = [];

  for (const request of filtered) {
    const workspace = await workspacesRepo.findWorkspaceById(db, request.workspaceId);
    if (!workspace) {
      continue;
    }

    const items = await requestsRepo.listRequestItems(db, request.id);
    const pendingCount = items.filter((i) =>
      i.status === 'PENDING_UPLOAD' ||
      i.status === 'REJECTED' ||
      i.status === 'REVISION_REQUESTED',
    ).length;

    const payloadPreview = buildZeroPiiReminderPreview(workspace, request, pendingCount);
    const nextReminderAt =
      request.remindersSent + 1 >= request.maxReminders
        ? null
        : computeNextReminderAt(request.reminderCadence, request.expiresAt, now);

    const log = await db.transaction(async (tx) => {
      const createdLog = await remindersRepo.createReminderLog(tx, {
        workspaceId: workspace.id,
        requestId: request.id,
        channel: 'EMAIL_SIMULATION',
        triggerType: 'SCHEDULED',
        deliveryStatus: 'SIMULATED',
        payloadPreview,
        dispatchedAt: nowIso,
      });

      await requestsRepo.markReminderSent(tx, {
        requestId: request.id,
        nextReminderAt,
        updatedAt: nowIso,
      });

      await recordAuditEventInTx(tx, {
        workspaceId: workspace.id,
        eventType: 'REMINDER_DISPATCHED',
        actorType: actor.actorType,
        actorId: actor.userId,
        requestId: request.id,
        payload: {
          reminderLogId: createdLog.id,
          triggerType: 'SCHEDULED',
          channel: 'EMAIL_SIMULATION',
          cadence: request.reminderCadence,
          pendingCount,
        },
        createdAt: nowIso,
      });

      return createdLog;
    });

    logs.push(log);
  }

  return {
    dispatchedCount: logs.length,
    logs,
  };
}
