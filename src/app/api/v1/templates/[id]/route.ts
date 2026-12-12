import type { NextRequest } from 'next/server';
import { templatesRepo } from '@/lib/db';
import {
  createOrUpdateTemplateSchema,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  validateTemplateRuleBounds,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function PUT(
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
      'System compliance templates cannot be modified directly. Clone to customize.',
    );
  }
  if (existing.workspaceId !== workspace.id) {
    return jsonError(404, 'TEMPLATE_NOT_FOUND', 'Checklist template not found.');
  }

  const parsed = await parseJsonBody(req, createOrUpdateTemplateSchema, 422);
  if (!parsed.ok) {
    return parsed.response;
  }

  const boundsError = validateTemplateRuleBounds(parsed.data.items);
  if (boundsError) {
    return jsonError(422, 'INVALID_RULE_BOUNDS', boundsError);
  }

  const updated = await db.transaction(async (tx) => {
    const next = await templatesRepo.updateCustomTemplate(tx, workspace.id, id, {
      name: parsed.data.name,
      category: parsed.data.category,
      description: parsed.data.description,
      items: parsed.data.items,
    });
    if (!next) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'TEMPLATE_UPDATED',
      actorType: user.role,
      actorId: user.id,
      payload: {
        templateId: next.id,
        category: next.category,
        itemCount: next.items.length,
      },
    });

    return next;
  });

  if (!updated) {
    return jsonError(404, 'TEMPLATE_NOT_FOUND', 'Checklist template not found.');
  }

  return jsonOk({ template: updated });
}
