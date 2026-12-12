import type { DbExecutor } from '../client';
import type {
  ChecklistTemplate,
  TemplateCategory,
  TemplateItemRule,
} from '../types';
import {
  asBool,
  asIso,
  asJson,
  asNullableString,
  nowIso,
  prefixedUlid,
} from './helpers';

export interface CreateTemplateInput {
  id?: string;
  workspaceId: string;
  name: string;
  category: TemplateCategory;
  description?: string;
  items: TemplateItemRule[];
  createdByUserId: string;
  createdAt?: string;
}

export interface UpdateTemplateInput {
  name?: string;
  category?: TemplateCategory;
  description?: string;
  items?: TemplateItemRule[];
}

function mapTemplateRow(row: Record<string, unknown>): ChecklistTemplate {
  return {
    id: String(row.id),
    workspaceId: asNullableString(row.workspace_id),
    isSystem: asBool(row.is_system),
    name: String(row.name),
    category: String(row.category) as TemplateCategory,
    description: String(row.description ?? ''),
    items: asJson<TemplateItemRule[]>(row.items_json),
    isArchived: asBool(row.is_archived),
    createdByUserId: asNullableString(row.created_by_user_id),
    createdAt: asIso(row.created_at),
    updatedAt: asIso(row.updated_at),
  };
}

const TEMPLATE_COLS = `
  id, workspace_id, is_system, name, category, description, items_json,
  is_archived, created_by_user_id, created_at, updated_at
`;

export async function listTemplates(
  db: DbExecutor,
  params: {
    workspaceId: string;
    category?: TemplateCategory;
    includeArchived?: boolean;
  },
): Promise<{
  systemTemplates: ChecklistTemplate[];
  customTemplates: ChecklistTemplate[];
}> {
  const conditions = ['(is_system = ? OR workspace_id = ?)'];
  const values: unknown[] = [true, params.workspaceId];

  if (params.category) {
    conditions.push('category = ?');
    values.push(params.category);
  }

  if (!params.includeArchived) {
    conditions.push('is_archived = ?');
    values.push(false);
  }

  const rows = await db.query(
    `SELECT ${TEMPLATE_COLS}
     FROM checklist_templates
     WHERE ${conditions.join(' AND ')}
     ORDER BY is_system DESC, created_at ASC`,
    values,
  );

  const all = rows.map(mapTemplateRow);
  return {
    systemTemplates: all.filter((t) => t.isSystem),
    customTemplates: all.filter((t) => !t.isSystem),
  };
}

export async function findTemplateById(
  db: DbExecutor,
  templateId: string,
): Promise<ChecklistTemplate | null> {
  const row = await db.queryOne(
    `SELECT ${TEMPLATE_COLS} FROM checklist_templates WHERE id = ?`,
    [templateId],
  );
  return row ? mapTemplateRow(row) : null;
}

export async function findAccessibleTemplateById(
  db: DbExecutor,
  templateId: string,
  workspaceId: string,
): Promise<ChecklistTemplate | null> {
  const row = await db.queryOne(
    `SELECT ${TEMPLATE_COLS}
     FROM checklist_templates
     WHERE id = ? AND (is_system = ? OR workspace_id = ?)`,
    [templateId, true, workspaceId],
  );
  return row ? mapTemplateRow(row) : null;
}

export async function createTemplate(
  db: DbExecutor,
  input: CreateTemplateInput,
): Promise<ChecklistTemplate> {
  const id = input.id ?? prefixedUlid('tpl');
  const now = input.createdAt ?? nowIso();

  await db.execute(
    `INSERT INTO checklist_templates (
      id, workspace_id, is_system, name, category, description, items_json,
      is_archived, created_by_user_id, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      false,
      input.name.trim(),
      input.category,
      (input.description ?? '').trim(),
      JSON.stringify(input.items),
      false,
      input.createdByUserId,
      now,
      now,
    ],
  );

  const created = await findTemplateById(db, id);
  if (!created) {
    throw new Error(`Failed to fetch newly created template "${id}"`);
  }
  return created;
}

export async function cloneTemplate(
  db: DbExecutor,
  params: {
    sourceTemplateId: string;
    workspaceId: string;
    createdByUserId: string;
    name?: string;
  },
): Promise<ChecklistTemplate | null> {
  const source = await findAccessibleTemplateById(
    db,
    params.sourceTemplateId,
    params.workspaceId,
  );
  if (!source) {
    return null;
  }

  return createTemplate(db, {
    workspaceId: params.workspaceId,
    name: params.name?.trim() || `${source.name} (Copy)`,
    category: source.category,
    description: source.description,
    items: source.items,
    createdByUserId: params.createdByUserId,
  });
}

export async function updateCustomTemplate(
  db: DbExecutor,
  workspaceId: string,
  templateId: string,
  input: UpdateTemplateInput,
): Promise<ChecklistTemplate | null> {
  const sets: string[] = [];
  const params: unknown[] = [];

  if (input.name !== undefined) {
    sets.push('name = ?');
    params.push(input.name.trim());
  }
  if (input.category !== undefined) {
    sets.push('category = ?');
    params.push(input.category);
  }
  if (input.description !== undefined) {
    sets.push('description = ?');
    params.push(input.description.trim());
  }
  if (input.items !== undefined) {
    sets.push('items_json = ?');
    params.push(JSON.stringify(input.items));
  }

  if (sets.length === 0) {
    return findAccessibleTemplateById(db, templateId, workspaceId);
  }

  sets.push('updated_at = ?');
  params.push(nowIso());
  params.push(templateId);
  params.push(workspaceId);
  params.push(false);

  const res = await db.execute(
    `UPDATE checklist_templates
     SET ${sets.join(', ')}
     WHERE id = ? AND workspace_id = ? AND is_system = ?`,
    params,
  );

  if (res.changes === 0) {
    return null;
  }
  return findTemplateById(db, templateId);
}

export async function setTemplateArchived(
  db: DbExecutor,
  workspaceId: string,
  templateId: string,
  archived: boolean,
): Promise<ChecklistTemplate | null> {
  const res = await db.execute(
    `UPDATE checklist_templates
     SET is_archived = ?, updated_at = ?
     WHERE id = ? AND workspace_id = ? AND is_system = ?`,
    [archived, nowIso(), templateId, workspaceId, false],
  );
  if (res.changes === 0) {
    return null;
  }
  return findTemplateById(db, templateId);
}
