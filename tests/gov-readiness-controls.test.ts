// SPDX-License-Identifier: Apache-2.0

import { afterEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import {
  appendSecurityEvent,
  buildSecurityEvent,
  canonicalize,
  verifySecurityEventChain,
} from '../lib/security-events.js';
import {
  assertProductionKeyCustody,
  createExternalCustodySigner,
} from '../lib/key-custody.js';
import {
  productionReceiptVerifierOptions,
  verifyReceiptForProduction,
} from '../lib/gov-receipt-verifier.js';
import { getGovVerifierConfig } from '../lib/env.js';
import { resolveAuthorizedOrg } from '../lib/tenant-binding.js';
import { runKeyCompromiseDrill } from '../scripts/drills/key-compromise-drill.mjs';

function signedReceipt({ action = 'payment.release', outcome = 'allow', ...members }: Record<string, any> = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const payload = {
    receipt_id: 'rcpt_gov_test',
    subject: 'ep:subject:test',
    created_at: new Date().toISOString(),
    claim: { action_type: action, outcome },
    ...members,
  };
  const signature = crypto.sign(null, Buffer.from(canonicalize(payload), 'utf8'), privateKey).toString('base64url');
  const publicKeyB64u = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  return {
    publicKeyB64u,
    doc: {
      '@version': 'EP-RECEIPT-v1',
      payload,
      public_key: publicKeyB64u,
      signature: { algorithm: 'Ed25519', value: signature },
    },
  };
}

describe('EP_RECEIPT_AUDIENCE: whom a receipt has to be for', () => {
  const OURS = 'ep:org:acme:production';
  /** What a deployment with this setting says to a receipt of the issuer it pins. */
  const verdict = (setting: string | undefined, members: object) => {
    const { doc, publicKeyB64u } = signedReceipt(members);
    vi.stubEnv('EP_TRUSTED_ISSUER_KEYS', publicKeyB64u);
    vi.stubEnv('EP_RECEIPT_AUDIENCE', setting);
    const result = verifyReceiptForProduction(doc, { action: 'payment.release' });
    return result.ok ? 'accepted' : result.reason;
  };
  afterEach(() => vi.unstubAllEnvs());

  it('accepts a receipt that names somebody only when the setting has exactly that value', () => {
    for (const setting of [OURS, ` ${OURS} `, `ep:org:acme:staging, ${OURS}`, JSON.stringify([OURS])]) {
      expect(verdict(setting, { audience: OURS }), setting).toBe('accepted');
      expect(verdict(setting, { audience: 'ep:org:mallory:production' }), setting).toBe('audience_mismatch');
      expect(verdict(setting, {}), setting).toBe('audience_missing');
    }
  });

  it('while it is not set, only a receipt that names nobody is accepted', () => {
    for (const setting of [undefined, '', '  ']) {
      expect(verdict(setting, {})).toBe('accepted');
      expect(verdict(setting, { audience: OURS })).toBe('audience_unpinned');
    }
  });

  it('a setting that names nobody or cannot be read never counts as not set', () => {
    for (const setting of [',', '[]', '[""]']) {
      for (const members of [{}, { audience: OURS }]) expect(verdict(setting, members), setting).toBe('audience_option_invalid');
    }
    vi.stubEnv('EP_RECEIPT_AUDIENCE', `[${OURS}`);
    expect(() => getGovVerifierConfig()).toThrow(/EP_RECEIPT_AUDIENCE/);
  });
});

describe('government readiness controls', () => {
  it('production receipt verifier pins keys and refuses inline-only trust', () => {
    const { doc, publicKeyB64u } = signedReceipt();

    const opts = productionReceiptVerifierOptions({
      action: 'payment.release',
      config: { trustedIssuerKeys: [], govStrict: true },
    });
    expect(opts.allowInlineKey).toBe(false);
    expect(opts.trustedKeys).toEqual([]);

    const rejected = verifyReceiptForProduction(doc, {
      action: 'payment.release',
      config: { trustedIssuerKeys: [], govStrict: true },
    });
    expect(rejected.ok).toBe(false);
    expect(rejected.reason).toBe('no_trusted_keys_configured');

    const accepted = verifyReceiptForProduction(doc, {
      action: 'payment.release',
      config: { trustedIssuerKeys: [publicKeyB64u], govStrict: true },
    });
    expect(accepted.ok).toBe(true);
  });

  it('non-demo production verifier refuses inline keys even outside gov-strict mode', () => {
    const { doc } = signedReceipt();
    const result = verifyReceiptForProduction(doc, {
      action: 'payment.release',
      config: { trustedIssuerKeys: [], govStrict: false },
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toBe('no_trusted_keys_configured');
  });

  it('security events redact secrets and detect hash-chain tampering', () => {
    const first = buildSecurityEvent({
      eventType: 'receipt.challenge',
      tenantId: 'org_1',
      payload: { authorization: 'Bearer secret', nested: { api_key: 'ep_live_bad' }, action: 'delete' },
      createdAt: '2026-06-28T00:00:00.000Z',
    });
    expect(first.payload_json.authorization).toBe('[redacted]');
    expect(first.payload_json.nested.api_key).toBe('[redacted]');

    const second = buildSecurityEvent({
      eventType: 'receipt.consume',
      tenantId: 'org_1',
      previousHash: first.event_hash,
      payload: { receipt_id: 'tr_1' },
      createdAt: '2026-06-28T00:01:00.000Z',
    });
    expect(verifySecurityEventChain([first, second]).ok).toBe(true);

    const tampered = { ...second, payload_json: { receipt_id: 'tr_2' } };
    const report = verifySecurityEventChain([first, tampered]);
    expect(report.ok).toBe(false);
    expect(report.errors.join(' ')).toContain('payload_hash mismatch');
  });

  it('refuses payload members that the event hash cannot faithfully bind', () => {
    expect(() => buildSecurityEvent({
      eventType: 'receipt.challenge',
      payload: { visible: 'same', omitted: undefined },
    })).toThrow(/canonicalization profile/);
    expect(() => buildSecurityEvent({
      eventType: 'receipt.challenge',
      payload: { visible: 'same', hidden: new Map([['authority', 'different']]) },
    })).toThrow(/canonicalization profile/);

    const symbol = Symbol('unbound');
    expect(() => buildSecurityEvent({
      eventType: 'receipt.challenge',
      payload: { visible: 'same', [symbol]: 'different' },
    })).toThrow(/canonicalization profile/);
  });

  it('refuses accessor-backed event material without invoking it', () => {
    let reads = 0;
    const payload = Object.defineProperty({}, 'authority', {
      enumerable: true,
      get() {
        reads += 1;
        return 'admin';
      },
    });
    expect(() => buildSecurityEvent({ eventType: 'receipt.challenge', payload })).toThrow(/canonicalization profile/);
    expect(reads).toBe(0);
  });

  it('security event appender retries when a concurrent append wins the chain parent', async () => {
    const rows = [];
    let inserts = 0;
    const supabase = {
      from(table) {
        expect(table).toBe('security_events');
        return {
          select() {
            const q = {
              order: () => q,
              limit: () => q,
              eq: () => q,
              is: () => q,
              then(resolve) {
                return Promise.resolve({
                  data: rows.at(-1) ? [{ event_hash: rows.at(-1).event_hash }] : [],
                  error: null,
                }).then(resolve);
              },
            };
            return q;
          },
          async insert(row) {
            inserts += 1;
            if (inserts === 1) {
              rows.push(buildSecurityEvent({
                eventType: 'security.concurrent_winner',
                tenantId: row.tenant_id,
                payload: { winner: true },
                previousHash: row.previous_hash,
                createdAt: '2026-06-28T00:00:00.000Z',
              }));
              return { error: { code: '23505', message: 'duplicate chain parent' } };
            }
            rows.push(row);
            return { error: null };
          },
        };
      },
    };

    const row = await appendSecurityEvent({
      eventType: 'security.retry_test',
      tenantId: 'org_retry',
      payload: { ok: true },
      createdAt: '2026-06-28T00:01:00.000Z',
    }, { supabase, forwardSiem: false });

    expect(inserts).toBe(2);
    expect(row.previous_hash).toBe(rows[0].event_hash);
    expect(new Date(row.created_at).getTime()).toBeGreaterThanOrEqual(
      new Date(rows[0].created_at).getTime(),
    );
    expect(verifySecurityEventChain(rows).ok).toBe(true);
  });

  it('key custody fails closed for local keys in government mode', async () => {
    const denied = assertProductionKeyCustody({ mode: 'local-dev', govStrict: true, isProduction: false });
    expect(denied.ok).toBe(false);
    expect(denied.reason).toBe('local_key_custody_forbidden');

    const signer = createExternalCustodySigner({
      mode: 'kms',
      keyId: 'kms://gov/test-key',
      sign: async (bytes, context) => `${context.keyId}:${bytes.toString('hex')}`,
    });
    await expect(signer.sign(Buffer.from('ok'))).resolves.toBe('kms://gov/test-key:6f6b');
  });

  it('tenant binding rejects body organization mismatch and unbound gov writes', () => {
    const auth = { entity: { entity_id: 'ent_1', organization_id: 'org_a' } };
    expect(resolveAuthorizedOrg(auth, 'org_b', { requireBound: true }).error.code).toBe('organization_mismatch');
    expect(resolveAuthorizedOrg({ entity: { entity_id: 'ent_2' } }, 'org_a', { requireBound: true }).error.code).toBe('entity_not_org_bound');
    expect(resolveAuthorizedOrg(auth, 'org_a', { requireBound: true }).organizationId).toBe('org_a');
  });

  it('key compromise drill proves old authorization is refused after revocation', () => {
    const result = runKeyCompromiseDrill();
    expect(result.before_revocation_seen).toBe(false);
    expect(result.revocation_statement_valid).toBe(true);
    expect(result.after_revocation_seen).toBe(true);
    expect(result.accepted_after_revocation).toBe(false);
  });

  it('static government readiness gate passes', () => {
    const root = resolve(import.meta.dirname, '..');
    const out = execFileSync('node', ['scripts/gov-readiness-check.mjs'], {
      cwd: root,
      encoding: 'utf8',
    });
    expect(out).toContain('PASSED');
  });
});
