import type { NextRequest } from 'next/server';
import { templatesRepo } from '@/lib/db';
import { TEMPLATE_CATEGORIES, type TemplateCategory } from '@/lib/db/types';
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

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const rawCategory = req.nextUrl.searchParams.get('category')?.trim();
  let category: TemplateCategory | undefined;
  if (rawCategory) {
    if (!TEMPLATE_CATEGORIES.includes(rawCategory as TemplateCategory)) {
      return jsonError(400, 'INVALID_CATEGORY', 'Invalid template category filter.');
    }
    category = rawCategory as TemplateCategory;
  }

  const includeArchivedParam = req.nextUrl.searchParams.get('includeArchived');
  const includeArchived =
    includeArchivedParam === 'true' || includeArchivedParam === '1';

  const result = await templatesRepo.listTemplates(auth.db, {
    workspaceId: auth.workspace.id,
    category,
    includeArchived,
  });

  return jsonOk(result);
}

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, createOrUpdateTemplateSchema, 422);
  if (!parsed.ok) {
    return parsed.response;
  }

  const boundsError = validateTemplateRuleBounds(parsed.data.items);
  if (boundsError) {
    return jsonError(422, 'INVALID_RULE_BOUNDS', boundsError);
  }

  const { db, user, workspace } = auth;
  const template = await db.transaction(async (tx) => {
    const created = await templatesRepo.createTemplate(tx, {
      workspaceId: workspace.id,
      name: parsed.data.name,
      category: parsed.data.category,
      description: parsed.data.description,
      items: parsed.data.items,
      createdByUserId: user.id,
    });

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'TEMPLATE_CREATED',
      actorType: user.role,
      actorId: user.id,
      payload: {
        templateId: created.id,
        category: created.category,
        itemCount: created.items.length,
      },
    });

    return created;
  });

  return jsonOk({ template }, 201);
}
