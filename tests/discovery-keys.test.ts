/**
 * /api/discovery/keys — operator signing-key publication.
 *
 * The discovery document (served at /.well-known/ep-keys.json via next.config.js
 * rewrite) must advertise the operator commit signing key (ep-signing-key-1,
 * key_class C) that signs /evidence EP-RECEIPT-v1 documents, so a verifier
 * following a receipt's discovery link can pin the signer. Only the PUBLIC SPKI
 * is ever published; the seed must never leak; and an ephemeral dev key must not
 * be advertised when no real key is configured.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'node:crypto';

const mockGetGuardedClient = vi.fn();
vi.mock('@/lib/write-guard', () => ({
  getGuardedClient: (...args) => mockGetGuardedClient(...args),
}));
vi.mock('@/lib/logger.js', () => ({ logger: { warn() {}, error() {}, info() {} } }));
vi.mock('../lib/logger.js', () => ({ logger: { warn() {}, error() {}, info() {} } }));

import { GET } from '../app/api/discovery/keys/route.js';
import { _resetForTesting } from '../lib/guard-evidence-receipt.js';
import { canonicalize, verifyFederatedReceiptOffline } from '../packages/verify/index.js';

// Minimal Supabase stub: every chain resolves to empty so the route's entity
// query path is a clean no-op, and no operator key is revoked.
function stubClient() {
  const chain = {
    select: () => chain,
    eq: () => chain,
    order: () => chain,
    in: () => Promise.resolve({ data: [], error: null }),
    limit: () => Promise.resolve({ data: [], error: null }),
  };
  return { from: () => chain };
}

const ORIG_KEY = process.env.EP_COMMIT_SIGNING_KEY;

describe('GET /api/discovery/keys — operator signing key', () => {
  beforeEach(() => {
    mockGetGuardedClient.mockReturnValue(stubClient());
    _resetForTesting();
  });
  afterEach(() => {
    if (ORIG_KEY === undefined) delete process.env.EP_COMMIT_SIGNING_KEY;
    else process.env.EP_COMMIT_SIGNING_KEY = ORIG_KEY;
    _resetForTesting();
  });

  it('publishes ep-signing-key-1 (public SPKI, key_class C) when a key is configured', async () => {
    const seed = crypto.randomBytes(32).toString('base64');
    process.env.EP_COMMIT_SIGNING_KEY = seed;
    _resetForTesting();

    const res = await GET();
    const body = await res.json();

    const k = body.operator_signing_keys?.['ep-signing-key-1'];
    expect(k).toBeTruthy();
    expect(k.key_class).toBe('C');
    expect(k.algorithm).toBe('Ed25519');
    expect(k.key_id).toBe('ep-signing-key-1');
    expect(typeof k.public_key).toBe('string');
    expect(k.public_key.length).toBeGreaterThan(20);

    // The published key must be the PUBLIC half — the seed must never leak.
    expect(JSON.stringify(body)).not.toContain(seed);
    // It must equal the SPKI the evidence path serves (same derivation).
    const { getEvidenceSigningKeypair } = await import('../lib/guard-evidence-receipt.js');
    expect(k.public_key).toBe(getEvidenceSigningKeypair().publicKeySpkiB64u);
  });

  it('advertises no operator signing key when none is configured (no ephemeral key)', async () => {
    delete process.env.EP_COMMIT_SIGNING_KEY;
    _resetForTesting();

    const res = await GET();
    const body = await res.json();
    expect(body.operator_signing_keys).toEqual({});
  });

  describe('with keys kept in EP_COMMIT_SIGNING_KEYS', () => {
    const KEPT = Buffer.alloc(32, 9);
    const KEPT_SPKI = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), KEPT]).toString('base64url');

    async function published(revocations: () => unknown, keys: Record<string, unknown> = { 'old-key': KEPT.toString('base64') }) {
      vi.stubEnv('EP_COMMIT_SIGNING_KEY', crypto.randomBytes(32).toString('base64'));
      vi.stubEnv('EP_COMMIT_SIGNING_KEY_ID', 'new-key');
      vi.stubEnv('EP_COMMIT_SIGNING_KEYS', JSON.stringify(keys));
      _resetForTesting();
      const client = stubClient();
      mockGetGuardedClient.mockReturnValue({
        from: (table: string) => (table === 'revoked_commit_keys'
          ? { select: () => ({ in: async () => revocations() }) }
          : client.from()),
      });
      return (await (await GET()).json()).operator_signing_keys;
    }
    afterEach(() => { vi.unstubAllEnvs(); });

    it('publishes the current key and each kept one under its own label', async () => {
      const keys = await published(() => ({ data: [], error: null }));
      expect(Object.keys(keys)).toEqual(['old-key', 'new-key']);
      expect(keys['old-key']).toEqual({ public_key: KEPT_SPKI, algorithm: 'Ed25519', key_class: 'C', key_id: 'old-key' });
      expect(keys['new-key'].key_id).toBe('new-key');
    });

    it('marks a revoked key as compromised, also when it is the current one', async () => {
      const revoked_at = '2026-12-30T00:00:00+00:00';
      const old = await published(() => ({ data: [{ kid: 'old-key', revoked_at }], error: null }));
      expect(old['old-key']).toMatchObject({ status: 'compromised', revoked_at });
      expect(old['new-key']).not.toHaveProperty('status');
      const current = await published(() => ({ data: [{ kid: 'new-key', revoked_at }], error: null }));
      expect(current['new-key']).toMatchObject({ status: 'compromised', revoked_at });
    });

    it.each([
      ['fails', () => ({ data: null, error: { message: 'down' } })],
      ['throws', () => { throw new Error('down'); }],
    ])('publishes only the current key when the revocation lookup %s', async (_case, revocations) => {
      expect(Object.keys(await published(revocations))).toEqual(['new-key']);
    });

    it('leaves out what is no usable key', async () => {
      expect(Object.keys(await published(() => ({ data: [], error: null }), { typo: 5, spki: KEPT_SPKI }))).toEqual(['new-key']);
    });
  });

  it('sends a verifier to its own address, and on the hosted service nothing changes', async () => {
    delete process.env.EP_COMMIT_SIGNING_KEY;
    _resetForTesting();
    const hosted = {
      version: '1.1',
      operator_id: 'ep_operator_emilia_primary',
      protocol_version: 'EP-CORE-v1.0',
      cache_ttl_seconds: 60,
      verify_url_template: 'https://www.emiliaprotocol.ai/api/verify/{receipt_id}',
      operator_signing_keys: {},
      keys: {},
      historical_keys: {},
    };
    try {
      // Unset, and as an air-gapped install without an address passes it.
      for (const unset of [undefined, '']) {
        vi.stubEnv('EP_PUBLIC_BASE_URL', unset);
        expect(await (await GET()).json()).toEqual(hosted);
      }
      vi.stubEnv('EP_PUBLIC_BASE_URL', 'https://ep.enclave.example');
      expect(await (await GET()).json()).toEqual({
        ...hosted, verify_url_template: 'https://ep.enclave.example/api/verify/{receipt_id}',
      });
      // A setting that ends in a slash does not put two into the address.
      for (const slashes of ['/', '//']) {
        vi.stubEnv('EP_PUBLIC_BASE_URL', `https://www.emiliaprotocol.ai${slashes}`);
        expect(await (await GET()).json()).toEqual(hosted);
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('limits public key discovery cache to 60 seconds with revalidation', async () => {
    delete process.env.EP_COMMIT_SIGNING_KEY;
    _resetForTesting();

    const res = await GET();
    const body = await res.json();

    expect(body.cache_ttl_seconds).toBe(60);
    expect(res.headers.get('cache-control')).toBe('public, max-age=60, must-revalidate');
  });
});

// A client that, like the database, returns only the columns the route asks for.
function clientWithRows(rows: Record<string, Record<string, unknown>[]>) {
  return {
    from: (table: string) => {
      let columns: string[] = [];
      const chain = {
        select: (list: string) => { columns = list.split(',').map((c) => c.trim()); return chain; },
        order: () => chain,
        limit: () => Promise.resolve({
          data: (rows[table] ?? []).map((row) => Object.fromEntries(columns.map((c) => [c, row[c]]))),
          error: null,
        }),
      };
      return chain;
    },
  };
}

function signingKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
}

function receiptFrom(signer: string, key: ReturnType<typeof signingKey>, issuedAt: string) {
  const payload = { receipt_id: 'r-1', issued_at: issuedAt, claim: { action_type: 'x', outcome: 'allow' } };
  return {
    '@version': 'EP-RECEIPT-v1',
    payload,
    signature: {
      algorithm: 'Ed25519',
      signer,
      value: crypto.sign(null, Buffer.from(canonicalize(payload)), key.privateKey).toString('base64url'),
    },
  };
}

// Column names as in supabase/migrations/20260612061134_094_entity_signing_key_history.sql.
describe('GET /api/discovery/keys — retired keys', () => {
  const RETIRED_AT = '2026-07-01T00:00:00+00:00';
  const oldKey = signingKey();
  const newKey = signingKey();

  async function publishedFor(retireReason: unknown) {
    mockGetGuardedClient.mockReturnValue(clientWithRows({
      entities: [{ entity_id: 'acme-agent', public_key: newKey.spki }],
      entity_signing_key_history: [{
        entity_id: 'acme-agent', public_key: oldKey.spki, algorithm: 'Ed25519',
        activated_at: null, retired_at: RETIRED_AT, retire_reason: retireReason,
      }],
    }));
    return (await GET()).json();
  }
  const verdict = (doc: any, issuedAt: string) => verifyFederatedReceiptOffline(
    receiptFrom('acme-agent', oldKey, issuedAt), doc, { trustedIssuers: ['acme-agent'] },
  );

  it('publishes retired_at, so a receipt from before a rotation still verifies', async () => {
    const doc = await publishedFor('rotation');
    expect(doc.historical_keys['acme-agent']).toEqual([
      { public_key: oldKey.spki, algorithm: 'Ed25519', retired_at: RETIRED_AT },
    ]);
    expect(verdict(doc, '2026-06-15T10:00:00Z')).toMatchObject({ verified: true, accepted: true, keyMatched: 'historical' });
    expect(verdict(doc, '2026-07-02T10:00:00Z')).toMatchObject({ verified: false, accepted: false });
  });

  it.each(['compromise', 'something new', null])('publishes a key retired for %j as compromised, without retired_at', async (reason) => {
    const doc = await publishedFor(reason);
    expect(doc.historical_keys['acme-agent']).toEqual([
      { public_key: oldKey.spki, algorithm: 'Ed25519', status: 'compromised', revoked_at: RETIRED_AT },
    ]);
    const refused = verdict(doc, '2026-06-15T10:00:00Z');
    expect(refused).toMatchObject({ verified: false, accepted: false });
    expect(refused.error).toMatch(/^operator_key_compromised: /);
  });
});
