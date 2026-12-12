import {
  evaluateAndDispatchDueReminders,
  jsonOk,
  requireAuth,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const result = await evaluateAndDispatchDueReminders(
    auth.db,
    auth.workspace.id,
    {
      userId: auth.user.id,
      actorType: auth.user.role,
    },
  );

  return jsonOk(result);
}
