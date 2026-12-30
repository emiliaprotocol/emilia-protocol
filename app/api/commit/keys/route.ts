/**
 * GET /api/commit/keys — Public signing key discovery (JWKS-style)
 *
 * Returns the Ed25519 public key(s) that EP Commits are verified with: the
 * current one, and those the operator keeps for a rotation.
 * No authentication required — this is a trust root discovery endpoint.
 *
 * `status` is "active", or "revoked" once the key's label was revoked with
 * POST /api/commit-keys/revoke. A consumer must accept nothing that a revoked
 * key signed, whenever it was signed. While the revocations cannot be read, the
 * answer is 503 and no key: any of them may be revoked.
 *
 * Consumers SHOULD NOT keep this response for longer than a minute, the time
 * /.well-known/ep-keys.json allows: until they fetch it again they go on
 * trusting a key that was revoked.
 *
 * @license Apache-2.0
 */

import { NextResponse } from 'next/server';
import { _internals } from '@/lib/commit';
import { epProblem } from '@/lib/errors';
import { readSigningKeyRevocations } from '@/lib/signing-key-revocations';
import { logger } from '../../../../lib/logger.js';

const UNAVAILABLE = 'Commit signing keys are temporarily unavailable';

export async function GET(): Promise<NextResponse> {
  try {
    // Trigger keypair initialization (populates trusted key registry)
    _internals.getPublicKeyBase64();

    // Return all trusted keys from the registry (supports key rotation)
    const trustedKeys = _internals.getAllTrustedKeys();

    const revocations = await readSigningKeyRevocations(trustedKeys.map(({ kid }) => kid));
    if (!revocations) return epProblem(503, 'commit_keys_unavailable', UNAVAILABLE);

    return NextResponse.json({
      keys: trustedKeys.map(({ kid, publicKeyBase64 }) => ({
        kid,
        algorithm: 'Ed25519',
        public_key_base64: publicKeyBase64,
        status: revocations.has(kid) ? 'revoked' : 'active',
      })),
      rotation_policy: {
        rotation_interval_days: 90,
        overlap_period_days: 14,
        // Also in public/.well-known/ep-trust.json and ep-protocol.json.
        revocation_mechanism:
          'A revoked key has the status revoked or is no longer listed. Accept nothing it signed, '
          + 'whenever it was signed. A key kept after a rotation stays listed as active',
      },
    });
  } catch (err) {
    logger.error('[commit-keys] Failed to retrieve signing keys:', err);
    return epProblem(500, 'commit_keys_unavailable', UNAVAILABLE);
  }
}
