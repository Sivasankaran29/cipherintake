import type { NextRequest } from 'next/server';
import { templatesRepo } from '@/lib/db';
import {
  archiveTemplateSchema,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { id } = await context.params;
  const { db, user, workspace } = auth;

  const existing = await templatesRepo.findTemplateById(db, id);
  if (!existing) {
    return jsonError(404, 'TEMPLATE_NOT_FOUND', 'Checklist template not found.');
  }
  if (existing.isSystem) {
    return jsonError(
      403,
      'SYSTEM_TEMPLATE_IMMUTABLE',
      'System compliance templates cannot be archived.',
    );
  }
  if (existing.workspaceId !== workspace.id) {
    return jsonError(404, 'TEMPLATE_NOT_FOUND', 'Checklist template not found.');
  }

  const parsed = await parseJsonBody(req, archiveTemplateSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const updated = await db.transaction(async (tx) => {
    const next = await templatesRepo.setTemplateArchived(
      tx,
      workspace.id,
      id,
      parsed.data.archived,
    );
    if (!next) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'TEMPLATE_ARCHIVED',
      actorType: user.role,
      actorId: user.id,
      payload: {
        templateId: next.id,
        archived: parsed.data.archived,
      },
    });

    return next;
  });

  if (!updated) {
    return jsonError(404, 'TEMPLATE_NOT_FOUND', 'Checklist template not found.');
  }

  return jsonOk({ template: updated });
}
