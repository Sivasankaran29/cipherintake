import type { DbExecutor } from '../client';
import type {
  ReminderChannel,
  ReminderDeliveryStatus,
  ReminderLog,
  ReminderPayloadPreview,
  ReminderTriggerType,
} from '../types';
import { asIso, asJson, nowIso, prefixedUlid } from './helpers';

export interface CreateReminderLogInput {
  id?: string;
  workspaceId: string;
  requestId: string;
  channel: ReminderChannel;
  triggerType: ReminderTriggerType;
  deliveryStatus: ReminderDeliveryStatus;
  payloadPreview: ReminderPayloadPreview;
  dispatchedAt?: string;
}

function mapReminderLogRow(row: Record<string, unknown>): ReminderLog {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    requestId: String(row.request_id),
    channel: String(row.channel) as ReminderChannel,
    triggerType: String(row.trigger_type) as ReminderTriggerType,
    deliveryStatus: String(row.delivery_status) as ReminderDeliveryStatus,
    payloadPreview: asJson<ReminderPayloadPreview>(row.payload_preview_json),
    dispatchedAt: asIso(row.dispatched_at),
  };
}

export async function createReminderLog(
  db: DbExecutor,
  input: CreateReminderLogInput,
): Promise<ReminderLog> {
  const id = input.id ?? prefixedUlid('rem');
  const dispatchedAt = input.dispatchedAt ?? nowIso();

  await db.execute(
    `INSERT INTO reminder_logs (
      id, workspace_id, request_id, channel, trigger_type,
      delivery_status, payload_preview_json, dispatched_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      input.requestId,
      input.channel,
      input.triggerType,
      input.deliveryStatus,
      JSON.stringify(input.payloadPreview),
      dispatchedAt,
    ],
  );

  return {
    id,
    workspaceId: input.workspaceId,
    requestId: input.requestId,
    channel: input.channel,
    triggerType: input.triggerType,
    deliveryStatus: input.deliveryStatus,
    payloadPreview: input.payloadPreview,
    dispatchedAt,
  };
}

export async function listReminderLogsForRequest(
  db: DbExecutor,
  requestId: string,
): Promise<ReminderLog[]> {
  const rows = await db.query(
    `SELECT id, workspace_id, request_id, channel, trigger_type,
            delivery_status, payload_preview_json, dispatched_at
     FROM reminder_logs
     WHERE request_id = ?
     ORDER BY dispatched_at DESC`,
    [requestId],
  );
  return rows.map(mapReminderLogRow);
}

export async function findLatestReminderForRequest(
  db: DbExecutor,
  requestId: string,
): Promise<ReminderLog | null> {
  const row = await db.queryOne(
    `SELECT id, workspace_id, request_id, channel, trigger_type,
            delivery_status, payload_preview_json, dispatched_at
     FROM reminder_logs
     WHERE request_id = ?
     ORDER BY dispatched_at DESC
     LIMIT 1`,
    [requestId],
  );
  return row ? mapReminderLogRow(row) : null;
}
