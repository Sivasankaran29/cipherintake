import { evaluateWorkspacePosture, jsonOk, maybeAlertLowPosture, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) return auth.response;

  const report = await evaluateWorkspacePosture(auth.db, auth.workspace.id);
  await maybeAlertLowPosture(auth.db, auth.workspace.id, report);
  return jsonOk({ ...report, generatedAt: new Date().toISOString() });
}
