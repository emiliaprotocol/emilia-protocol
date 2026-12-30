// SPDX-License-Identifier: Apache-2.0
// Verifiers read keys and signatures out of artifacts that nobody has
// authenticated yet. A field that is not text must be refused as it stands,
// never handed to a decoder: Buffer.from() also decodes any object that has a
// `length`, and allocates that many bytes for it.

import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createAuthorityDoc, docCoreDigest, verifyAuthorityChain, verifyEndorsement } from '../lib/authority/authority-doc.js';
import { canonicalize } from '../lib/canonical-json.js';
import { verifyEnvelope } from '../lib/envelope/index.js';
import { verifyX402Proof } from '../lib/require-receipt/x402.js';
import { renderAction, verifyDisplayAttestation } from '../lib/wysiwys/render.js';
import { receiptAssuranceTier } from '../packages/gate/src/index.ts';
import { reperformEvidence } from '../packages/gate/src/reports/reperform.ts';
import { ZK_RANGE_RECEIPT_VERSION, ZK_RANGE_SCHEME, verifyZkRangeReceipt } from '../packages/gate/src/zk-range-proof.ts';
import { verifyAuthorizationChain } from '../packages/verify/src/evidence-chain.ts';
import { verifyProvenanceOffline } from '../packages/verify/src/provenance.ts';

const HASH = `sha256:${'a'.repeat(64)}`;
const NOT_TEXT = [{ length: 4 }, { length: 4, 0: 65 }];

const realFrom = Buffer.from;
let decodes = 0;

beforeEach(() => {
  decodes = 0;
  (Buffer as any).from = (value: any, ...rest: any[]) => {
    if (value !== null && typeof value === 'object' && !Array.isArray(value)
        && !ArrayBuffer.isView(value) && !(value instanceof ArrayBuffer)) decodes += 1;
    return (realFrom as any)(value, ...rest);
  };
});
afterEach(() => { Buffer.from = realFrom; });

function ed25519() {
  const pair = crypto.generateKeyPairSync('ed25519');
  return { ...pair, spki: pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
}

describe.each(NOT_TEXT)('a presented key or signature that is not text: %j', (bad) => {
  // The x402 rail accepts any registered envelope profile from an
  // unauthenticated caller, so these run with no keys pinned, as it does.
  const envelopes: Array<[string, string, Record<string, unknown>]> = [
    ['revocation key', 'revocation', {
      '@version': 'EP-REVOCATION-v1', target_type: 'receipt', target_id: 'x', action_hash: HASH, revoker_id: 'r', reason: null,
      revoked_at: '2026-01-01T00:00:00Z', proof: { algorithm: 'Ed25519', revoker_key_id: 'k', public_key: bad, signature_b64u: 'AA' },
    }],
    ['execution-integrity key', 'execution-integrity', {
      '@version': 'EP-EXECUTION-INTEGRITY-v1', executor_id: 'e', executor_public_key: bad,
      approved_action_hash: HASH, executed_action_hash: HASH, signature_b64u: 'AA',
    }],
    ['provenance link key', 'provenance-chain', {
      '@version': 'EP-PROVENANCE-CHAIN-v1', delegation_chain: [{ proof: { public_key: bad, signed_payload_b64u: 'AA', signature_b64u: 'AA' } }],
    }],
    ['provenance link payload', 'provenance-chain', {
      '@version': 'EP-PROVENANCE-CHAIN-v1', delegation_chain: [{ proof: { public_key: 'AA', signed_payload_b64u: bad, signature_b64u: 'AA' } }],
    }],
    ['provenance advisory attestation', 'provenance-chain', {
      '@version': 'EP-PROVENANCE-CHAIN-v1', liability: { attestation: { public_key: bad, signed_payload_b64u: 'AA', signature_b64u: 'AA' } },
    }],
  ];

  it.each(envelopes)('x402 envelope refuses it undecoded: %s', (_name, profile, payload) => {
    const envelope = { ep: 'EP-ENVELOPE-v1', profile: `urn:ep:profile:${profile}:v1`, payload };
    expect(verifyX402Proof(envelope, { allowInlineKey: true, action: 'x' })).toMatchObject({ valid: false, reason: 'envelope_invalid' });
    expect(decodes).toBe(0);
  });

  it('x402 bare receipt refuses it undecoded, as signature or inline key', () => {
    const receipt = { '@version': 'EP-RECEIPT-v1', payload: { a: 1 }, signature: { algorithm: 'Ed25519', value: 'A'.repeat(86) } };
    expect(verifyX402Proof({ ...receipt, signature: { ...receipt.signature, value: bad } }, { allowInlineKey: true }))
      .toMatchObject({ valid: false, reason: 'bad_signature_encoding' });
    expect(verifyX402Proof({ ...receipt, public_key: bad }, { allowInlineKey: true }))
      .toMatchObject({ valid: false, reason: 'malformed_receipt' });
    expect(decodes).toBe(0);
  });

  it('refuses a signature under a pinned key: revocation and execution integrity', () => {
    const { spki } = ed25519();
    const revocation = { ...envelopes[0][2], proof: { algorithm: 'Ed25519', revoker_key_id: 'k', public_key: spki, signature_b64u: bad } };
    const execution = { ...envelopes[1][2], executor_public_key: spki, signature_b64u: bad };
    const wrap = (profile: string, payload: unknown) => ({ ep: 'EP-ENVELOPE-v1', profile: `urn:ep:profile:${profile}:v1`, payload });
    expect(verifyEnvelope(wrap('revocation', revocation), { revokerKeys: { r: { public_key: spki } } }).valid).toBe(false);
    expect(verifyEnvelope(wrap('execution-integrity', execution), { executorKeys: { e: { public_key: spki } } }).valid).toBe(false);
    expect(decodes).toBe(0);
  });

  it('authority chain and endorsement', () => {
    const root = ed25519();
    const doc = createAuthorityDoc({
      org: { name: 'Acme', domain: 'acme.example' }, issued_at: '2026-01-01T00:00:00Z',
      issuer_keys: [{ key: root.spki, valid_from: '2026-01-01T00:00:00Z', valid_to: '2027-01-01T00:00:00Z' }],
    }, root.privateKey);
    expect(verifyAuthorityChain([doc]).verified).toBe(true);
    for (const forged of [{ ...doc, root_key: bad }, { ...doc, sig: bad }, { ...doc, issuer_keys: [{ ...doc.issuer_keys[0], key: bad }] }]) {
      expect(verifyAuthorityChain([forged]).verified).toBe(false);
    }
    const doc_digest = docCoreDigest(doc);
    expect(verifyEndorsement({ doc_digest, by_key: root.spki, sig: bad }, doc)).toBe(false);
    expect(verifyEndorsement({ doc_digest, by_key: bad, sig: 'AA' }, doc)).toBe(false);
    expect(decodes).toBe(0);
  });

  it('display attestation signature, under a pinned signer', () => {
    const { spki } = ed25519();
    const action = { action_type: 'payment.release', amount: '1', currency: 'USD' };
    const { render_profile, action_hash, display_hash } = renderAction(action);
    const signed = { '@version': 'EP-DISPLAY-ATTESTATION-v1', render_profile, action_hash, display_hash };
    const proof = {
      algorithm: 'Ed25519', signer_key_id: 'k', public_key: spki, signature_b64u: bad,
      signed_payload_b64u: Buffer.from(canonicalize(signed), 'utf8').toString('base64url'),
    };
    const result = verifyDisplayAttestation(action, { ...signed, proof }, { displaySignerKeys: { k: { public_key: spki } } });
    expect(result).toMatchObject({ valid: false, errors: ['proof_invalid: proof_signature'] });
    expect(decodes).toBe(0);
  });

  it('published verifier: provenance and the evidence-chain receipt leg', () => {
    const { spki } = ed25519();
    for (const proof of [
      { public_key: bad, signed_payload_b64u: 'AA', signature_b64u: 'AA' },
      { public_key: spki, signed_payload_b64u: 'AA', signature_b64u: bad },
      { public_key: spki, signed_payload_b64u: bad, signature_b64u: 'AA' },
    ]) {
      expect(verifyProvenanceOffline({ '@version': 'EP-PROVENANCE-CHAIN-v1', delegation_chain: [{ proof }] }).valid).toBe(false);
    }
    const at = '2026-01-01T00:00:00Z';
    const chain = verifyAuthorizationChain({
      '@version': 'EP-AEC-v1', action: { a: 1 }, requirement: 'ep-receipt',
      components: [{ type: 'ep-receipt', evidence: { contexts: [{ policy_hash: HASH, approver: 'a' }], signoffs: [{ approver_key_id: 'k', webauthn: { authenticator_data: bad } }] } }],
    }, {
      verificationTime: at,
      policiesByType: { 'ep-receipt': {
        approver_keys: {}, log_public_key: spki, rp_id: 'x', allowed_origins: ['https://x'], expected_policy_hash: HASH,
        max_age_sec: 10, registry_checked_at: at, max_registry_age_sec: 10,
      } },
    });
    expect(chain.components[0]).toMatchObject({ valid: false, reason: 'component evidence did not verify' });
    expect(decodes).toBe(0);
  });

  it('gate: embedded approver keys, re-performed evidence, and range proofs', async () => {
    const { spki } = ed25519();
    const approverKeys = { k: { approver_id: 'a', key_class: 'A', public_key: spki } };
    const signoff = { context: { approver: 'a', decision: 'approved' }, webauthn: {} };
    const quorum = { action_hash: HASH, policy: { mode: 'threshold', required: 2 }, members: [{ approver_public_key: bad, signoff }] };
    expect(receiptAssuranceTier({ payload: { quorum, claim: {} } }, { approverKeys })).toBe('software');

    const report = await reperformEvidence(
      [{ kind: 'decision', action: 'x', signoff, approver_public_key: bad }],
      { approverKeys, rpId: 'x', allowedOrigins: ['https://x'] },
    );
    expect(report.receipts.failed[0].reason).toBe('signoff:approver_key_unpinned_or_ambiguous');

    expect(await verifyZkRangeReceipt({
      '@version': ZK_RANGE_RECEIPT_VERSION, scheme: ZK_RANGE_SCHEME, domain: 'd', commitments: [bad, bad], proof: bad,
      statement: { max: 10, num_bits: 8, policy_hash: HASH, action_predicate: 'p', base_receipt_digest: HASH, issuer_public_key: spki },
    })).toMatchObject({ ok: false });
    expect(decodes).toBe(0);
  });
});
