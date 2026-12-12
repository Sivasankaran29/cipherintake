import type { NextRequest } from 'next/server';
import { templatesRepo } from '@/lib/db';
import {
  cloneTemplateSchema,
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

  let name: string | undefined;
  const contentLength = req.headers.get('content-length');
  if (contentLength && contentLength !== '0') {
    const parsed = await parseJsonBody(req, cloneTemplateSchema, 400);
    if (!parsed.ok) {
      return parsed.response;
    }
    name = parsed.data.name;
  } else {
    try {
      const text = await req.text();
      if (text.trim().length > 0) {
        const raw = JSON.parse(text);
        const res = cloneTemplateSchema.safeParse(raw);
        if (!res.success) {
          return jsonError(400, 'VALIDATION_ERROR', 'Invalid clone template payload.', res.error.issues);
        }
        name = res.data.name;
      }
    } catch {
      return jsonError(400, 'INVALID_JSON', 'Request body must be valid JSON.');
    }
  }

  const { db, user, workspace } = auth;
  const cloned = await db.transaction(async (tx) => {
    const created = await templatesRepo.cloneTemplate(tx, {
      sourceTemplateId: id,
      workspaceId: workspace.id,
      createdByUserId: user.id,
      name,
    });
    if (!created) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'TEMPLATE_CLONED',
      actorType: user.role,
      actorId: user.id,
      payload: {
        templateId: created.id,
        sourceTemplateId: id,
      },
    });

    return created;
  });

  if (!cloned) {
    return jsonError(404, 'TEMPLATE_NOT_FOUND', 'Source checklist template not found.');
  }

  return jsonOk({ template: cloned }, 201);
}
