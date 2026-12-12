import { handleVaultPassphraseUpdate } from '@/lib/server/vault-helpers';

export const dynamic = 'force-dynamic';

export async function PUT(req: Request) {
  return handleVaultPassphraseUpdate(req, 'VAULT_PASSPHRASE_ROTATED');
}
