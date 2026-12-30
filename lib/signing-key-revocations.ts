// SPDX-License-Identifier: Apache-2.0

import { logger } from './logger.js';
import { getGuardedClient } from './write-guard.js';

/**
 * Which of these operator key labels were revoked with
 * POST /api/commit-keys/revoke, and when.
 *
 * Null when the revocations cannot be read. Any of the keys may be revoked then,
 * so a caller that publishes keys must not present them as good.
 */
export async function readSigningKeyRevocations(kids: string[]): Promise<Map<string, string> | null> {
  let reason: string;
  try {
    const { data, error } = await getGuardedClient()
      .from('revoked_commit_keys')
      .select('kid, revoked_at')
      .in('kid', kids);
    if (!error && Array.isArray(data)) return new Map(data.map((row) => [row.kid, row.revoked_at]));
    reason = error?.message ?? 'no rows returned';
  } catch (error) {
    reason = error instanceof Error ? error.message : String(error);
  }
  logger.warn('[signing-keys] key revocations cannot be read', { reason });
  return null;
}

/**
 * Throws unless this label is known not to be revoked. A signer asks before
 * anything it signed leaves the service, because nobody may accept what a
 * revoked key signed.
 */
export async function assertSigningKeyNotRevoked(kid: string): Promise<void> {
  const revocations = await readSigningKeyRevocations([kid]);
  if (!revocations) throw new Error('Signing refused: key revocations cannot be read');
  if (revocations.has(kid)) {
    logger.error('[signing-keys] signing refused, the label of the current key is revoked', { kid });
    throw new Error(`Signing refused: the key label "${kid}" is revoked`);
  }
}
