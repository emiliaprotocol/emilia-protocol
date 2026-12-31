import { NextResponse } from 'next/server';
import { getGuardedClient } from '@/lib/write-guard';
import { getPublicBaseUrl } from '@/lib/env';
import { epDbError } from '@/lib/errors';
import { getOperatorVerificationKeys } from '@/lib/guard-evidence-receipt';
import { readSigningKeyRevocations } from '@/lib/signing-key-revocations';

/**
 * GET /api/discovery/keys
 *
 * Serves the /.well-known/ep-keys.json discovery document — the operator's
 * published verification keys. This is one of the three federation surfaces
 * PIP-006 requires every conformant operator to publish; it is what
 * `@emilia-protocol/verify`'s federation client consumes to verify a receipt
 * issued by this operator without contacting it.
 *
 * Rewritten from /.well-known/ep-keys.json via next.config.js.
 *
 * Document shape (PIP-006 §"Federation contract" + §"Security considerations"):
 *   - operator_signing_keys: the operator's commit signing key(s) (key_class C),
 *                      by label, that sign /evidence EP-RECEIPT-v1 documents: the
 *                      current one, and those the operator keeps for a rotation.
 *                      Published so a verifier following a receipt's discovery
 *                      link can pin the signer out-of-band. A revoked key carries
 *                      status "compromised" and revoked_at, and verifies nothing.
 *                      PUBLIC SPKI only — never the seed; omitted when no real key
 *                      is configured so an ephemeral dev key is never advertised.
 *   - keys:            currently-valid federation signing keys, by entity_id
 *   - historical_keys: retired keys, by entity_id. A key retired by rotation
 *                      carries retired_at, so receipts signed before the rotation
 *                      remain verifiable. A key retired for any other reason
 *                      carries status "compromised" and revoked_at instead, and
 *                      verifies nothing (docs/FEDERATION-REGISTRY.md §1.2)
 *   - cache_ttl_seconds: how long a relying party MAY cache this document
 *   - verify_url_template: the verifier-of-record / revocation surface
 *
 * @public — no authentication required. Key discovery is a protocol property.
 */

const OPERATOR_ID = 'ep_operator_emilia_primary';
// Keep discovery cheap, but bound key-rotation propagation tightly. A stale
// verifier should not keep using an old registry view for five minutes after a
// rotation or revocation event.
const CACHE_TTL_SECONDS = 60;

/**
 * The operator commit signing keys (key_class C) sign the /evidence
 * EP-RECEIPT-v1 documents. Publish their PUBLIC halves here so a verifier that
 * follows a receipt's discovery link can pin the signer out-of-band. Only the
 * public SPKI is ever exposed — the seed (EP_COMMIT_SIGNING_KEY) never leaves
 * lib/guard-evidence-receipt.ts.
 *
 * A label revoked with POST /api/commit-keys/revoke is published as compromised
 * (docs/FEDERATION-REGISTRY.md §1.2), also while its key is still configured.
 * While the revocations cannot be read, only the current signer is published: a
 * kept key may be one that was revoked.
 */
async function publishedOperatorKeys(): Promise<Record<string, Record<string, unknown>>> {
  let keys: ReturnType<typeof getOperatorVerificationKeys>;
  try {
    keys = getOperatorVerificationKeys();
  } catch {
    return {}; // Misconfigured key -> advertise nothing rather than 500.
  }
  if (keys.length === 0) return {};

  const revokedAt = await readSigningKeyRevocations(keys.map((key) => key.keyId));
  const published: Record<string, Record<string, unknown>> = {};
  for (const { keyId, publicKeySpkiB64u, current } of keys) {
    if (!revokedAt && !current) continue;
    published[keyId] = {
      public_key: publicKeySpkiB64u,
      algorithm: 'Ed25519',
      key_class: 'C',
      key_id: keyId,
      ...(revokedAt?.has(keyId) ? { status: 'compromised', revoked_at: revokedAt.get(keyId) } : {}),
    };
  }
  return published;
}

/**
 * Keys could not be read. A directory without them would say that these issuers
 * publish no key, and would replace the good copy a relying party has cached.
 */
function unavailable(error: unknown): NextResponse {
  const response = epDbError(503, 'keys_lookup_failed', error, 'discovery/keys');
  response.headers.set('Cache-Control', 'no-store');
  return response;
}

export async function GET(): Promise<NextResponse> {
  const operator_signing_keys = await publishedOperatorKeys();

  const base = {
    version: '1.1',
    operator_id: OPERATOR_ID,
    protocol_version: 'EP-CORE-v1.0',
    cache_ttl_seconds: CACHE_TTL_SECONDS,
    // Where a relying party confirms a receipt is well-formed, signed by a key
    // advertised here, and not revoked (PIP-006 §"Federation contract" item 3).
    // Another deployment names its own address here (EP_PUBLIC_BASE_URL).
    verify_url_template: `${getPublicBaseUrl().replace(/\/+$/, '')}/api/verify/{receipt_id}`,
    operator_signing_keys,
  };

  try {
    const supabase = getGuardedClient();

    // Current signing keys.
    const { data: entities, error } = await supabase
      .from('entities')
      .select('entity_id, public_key')
      .limit(1000);

    if (error) return unavailable(error);

    const keys = {};
    for (const e of entities || []) {
      if (e.public_key) {
        keys[e.entity_id] = {
          public_key: e.public_key,
          algorithm: 'Ed25519',
        };
      }
    }

    // Retired signing keys (rotation safety). Read from the real history table
    // (migration 094). Older deployments do not have it; they advertise no
    // rotations, which is not an error.
    const { data: retired, error: historyError } = await supabase
      .from('entity_signing_key_history')
      .select('entity_id, public_key, algorithm, retired_at, retire_reason')
      .order('retired_at', { ascending: false })
      .limit(1000);
    if (historyError && !['42P01', 'PGRST205'].includes(historyError.code)) return unavailable(historyError);

    const historical_keys = {};
    for (const r of retired || []) {
      if (!r.public_key) continue;
      // The table records why a key was retired. Only 'rotation' leaves its
      // old receipts verifiable. Anything else is published as compromised,
      // and without retired_at: a verifier that does not know the marker
      // then refuses the key too, because it has no retirement date.
      (historical_keys[r.entity_id] ||= []).push({
        public_key: r.public_key,
        algorithm: r.algorithm || 'Ed25519',
        ...(r.retire_reason === 'rotation'
          ? { retired_at: r.retired_at }
          : { status: 'compromised', revoked_at: r.retired_at }),
      });
    }

    return NextResponse.json(
      { ...base, keys, historical_keys },
      {
        headers: {
          'Cache-Control': `public, max-age=${CACHE_TTL_SECONDS}, must-revalidate`,
          'Content-Type': 'application/json',
        },
      },
    );
  } catch (error) {
    return unavailable(error);
  }
}
