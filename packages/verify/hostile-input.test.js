// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as verify from './index.js';
import * as web from './web.js';

const { verifyReceiptBundle } = verify;

test('malformed receipt bundle refuses instead of throwing', () => {
  for (const documents of [undefined, null, 'documents', 42, {}]) {
    const result = verifyReceiptBundle({ '@version': 'EP-BUNDLE-v1', documents }, 'unused');
    assert.equal(result.valid, false, `documents=${JSON.stringify(documents)} must be invalid`);
    assert.match(String(result.failed[0]), /array/i);
  }
});

test('empty receipt bundle remains a valid empty bundle', () => {
  const result = verifyReceiptBundle({ '@version': 'EP-BUNDLE-v1', documents: [] }, 'unused');
  assert.deepEqual(result, { valid: true, total: 0, verified: 0, failed: [] });
});

// A presenter chooses every value in a document. Whatever stands there, a verifier
// gives a verdict. It never throws, and it never reads a list as its only entry.
const ODD_VALUES = [
  { toString: 1, valueOf: 1 }, { toString: null }, [{ toString: null }], ['x'], {}, [], null, 1.5, 1e21, -1, true, '', 'x',
];
const seedOf = (file, id) => {
  const corpus = JSON.parse(readFileSync(new URL(`../../conformance/vectors/${file}.json`, import.meta.url), 'utf8'));
  const vector = corpus.vectors.find((entry) => entry.id === id);
  assert.ok(vector, `${file} has no vector ${id}`);
  return { ...vector, common: corpus.common };
};
const pathsIn = (value, path = []) => (value !== null && typeof value === 'object'
  ? Object.keys(value).flatMap((key) => [[...path, key], ...pathsIn(value[key], [...path, key])]) : []);
const verdictOf = (result) => result.valid ?? result.ok ?? result.verified ?? result.currency_at_T?.status;

/** What each verifier is shown, and how it is called. `shown` names the part a presenter chooses. */
const VERIFIERS = {
  verifyReceipt: ['receipts.v1', 'accept_with_merkle_anchor_v2', 'document', (v) => verify.verifyReceipt(v.document, v.public_key)],
  'web verifyReceipt': ['receipts.v1', 'accept_with_merkle_anchor_v2', 'document', (v) => web.verifyReceipt(v.document, v.public_key)],
  verifyWebAuthnSignoff: ['signoffs.v1', 'accept_valid', 'signoff', (v) => verify.verifyWebAuthnSignoff(v.signoff, v.approver_public_key, { rpId: v.rp_id, allowedOrigins: v.allowed_origins })],
  verifyQuorum: ['quorum.v1', 'accept_signed_approvals', 'quorum', (v) => verify.verifyQuorum(v.quorum, {})],
  verifyTrustReceipt: ['trust-receipt.exec.v1', 'accept_valid_receipt', 'trust_receipt', (v) => verify.verifyTrustReceipt(v.trust_receipt, { approverKeys: v.verification.approver_keys, logPublicKey: v.verification.log_public_key, ...v.verify_opts })],
  verifyRevocation: ['revocation.exec.v1', 'accept_pinned_exact_binding', 'revocation', (v) => verify.verifyRevocation(v.target, v.revocation, { revokerKeys: v.revoker_keys, now: v.now })],
  verifyTimeAttestation: ['time-attestation.v1', 'accept_pinned_hash_bounds', 'time_attestation', (v) => verify.verifyTimeAttestation(v.time_attestation, { tsaKeys: v.tsa_keys, expectedHash: v.expected_hash })],
  verifyEvidenceRecord: ['evidence-record.v1', 'accept_two_link_sha256_then_sha384', 'evidence_record', (v) => verify.verifyEvidenceRecord(v.evidence_record, { tsaKeys: v.tsa_keys, protectedHash: v.protected_hash })],
  verifyConsumptionProof: ['consumption-proof.v1', 'accept_genuine_transition', 'consumption_proof', (v) => verify.verifyConsumptionProof(v.consumption_proof)],
  requireWitnessQuorum: ['witness.v1', 'accept_exactly_k', 'witness_quorum', ({ witness_quorum: w }) => verify.requireWitnessQuorum(w?.checkpoint, w?.cosignatures, w?.pinned, w?.k)],
  validateInitiatorAttestation: ['initiator-attestation.v1', 'accept_minimal', 'initiator_attestation', (v) => verify.validateInitiatorAttestation(v.initiator_attestation)],
  verifyProvenanceOffline: ['provenance.exec.v1', 'accept_valid_chain', 'provenance_chain', (v) => verify.verifyProvenanceOffline(v.provenance_chain, { delegationKeys: v.delegation_keys, rootVerification: v.root_verification, actionVerification: v.action_verification, now: v.now_ms })],
  verifyOutcomeBinding: ['outcome-binding.exec.v1', 'accept_real_receipt_and_executor_attestation', 'attestation', (v) => verify.verifyOutcomeBinding(v.common.receipt, v.attestation, { receiptOptions: v.common.receipt_options, executorKeys: v.executor_keys ?? v.common.executor_keys, now: v.common.now })],
  evaluateCurrency: ['currency.v1', 'stale_status_list_revokes_this', 'currency', (v) => verify.evaluateCurrency(v.currency?.args)],
};

for (const [name, [file, id, shown, run]] of Object.entries(VERIFIERS)) {
  test(`REGRESSION: ${name} refuses a value of the wrong kind instead of throwing`, async () => {
    const seed = seedOf(file, id);
    const untouched = verdictOf(await run(structuredClone(seed)));
    assert.ok(untouched === true || typeof untouched === 'string', `${name}: the vector itself must pass`);
    for (const path of pathsIn(seed[shown])) {
      for (const odd of ODD_VALUES) {
        const changed = structuredClone(seed);
        path.slice(0, -1).reduce((at, key) => at[key], changed[shown])[path.at(-1)] = structuredClone(odd);
        let result;
        try { result = await run(changed); } catch (error) {
          assert.fail(`${name} threw for ${path.join('.')} = ${JSON.stringify(odd)}: ${error.message}`);
        }
        assert.ok(['boolean', 'string'].includes(typeof verdictOf(result)), `${name}: ${path.join('.')} gave no verdict`);
      }
    }
  });
}

test('a digest in a list is not a digest', () => {
  const proof = seedOf('consumption-proof.v1', 'accept_genuine_transition').consumption_proof;
  proof.inclusion_proof.siblings[0] = [proof.inclusion_proof.siblings[0]];
  assert.equal(verify.verifyConsumptionProof(proof).valid, false);
  const statement = seedOf('initiator-attestation.v1', 'accept_minimal').initiator_attestation;
  assert.equal(verify.validateInitiatorAttestation({ ...statement, tool_chain_digest: [statement.tool_chain_digest] }).ok, false);
});

test('REGRESSION: an origin pin of the wrong kind refuses, it is not dropped', async () => {
  // allowedOrigins: 'https://app.example' switched the origin check off without a word.
  const v = seedOf('signoffs.v1', 'accept_valid');
  const receipt = seedOf('trust-receipt.exec.v1', 'accept_valid_receipt');
  const pins = { approverKeys: receipt.verification.approver_keys, logPublicKey: receipt.verification.log_public_key, ...receipt.verify_opts };
  for (const allowedOrigins of [v.allowed_origins[0], { 0: v.allowed_origins[0] }, 1, true, '']) {
    const opts = { rpId: v.rp_id, allowedOrigins };
    assert.equal(verify.verifyWebAuthnSignoff(v.signoff, v.approver_public_key, opts).valid, false, JSON.stringify(allowedOrigins));
    assert.equal((await web.verifyWebAuthnSignoff(v.signoff, v.approver_public_key, opts)).valid, false, JSON.stringify(allowedOrigins));
    assert.equal(verify.verifyTrustReceipt(receipt.trust_receipt, { ...pins, allowedOrigins }).valid, false, JSON.stringify(allowedOrigins));
  }
  for (const allowedOrigins of [undefined, null, v.allowed_origins]) {
    assert.equal(verify.verifyWebAuthnSignoff(v.signoff, v.approver_public_key, { rpId: v.rp_id, allowedOrigins }).valid, true);
  }
});

test('REGRESSION: an artifact hash of the wrong kind matches no evidence record', () => {
  const v = seedOf('evidence-record.v1', 'accept_two_link_sha256_then_sha384');
  const verdict = (protectedHash) => verify.verifyEvidenceRecord(v.evidence_record, { tsaKeys: v.tsa_keys, protectedHash }).valid;
  const hex = v.protected_hash.replace('sha256:', '');
  for (const wrong of [Buffer.from(hex, 'hex'), [v.protected_hash], {}, 0, '', 'sha256:']) assert.equal(verdict(wrong), false, JSON.stringify(wrong));
  for (const right of [v.protected_hash, hex, undefined, null]) assert.equal(verdict(right), true, String(right));
});

test('a clock beyond every date is unknown', () => {
  const { currency } = seedOf('currency.v1', 'stale_status_list_revokes_this');
  for (const now of [8.64e15 + 1, 1e21, Infinity, NaN]) {
    assert.equal(verify.evaluateCurrency({ ...currency.args, now }).currency_at_T.status, 'unknown', String(now));
  }
});
