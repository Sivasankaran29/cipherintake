import { handleVaultPassphraseUpdate } from '@/lib/server/vault-helpers';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  return handleVaultPassphraseUpdate(req, 'VAULT_RECOVERED_VIA_KEY');
}
