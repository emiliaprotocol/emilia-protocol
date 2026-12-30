// SPDX-License-Identifier: Apache-2.0
// Deterministic generator for the EP-RECEIPT-v1 cross-language conformance
// vectors. Fixed Ed25519 seeds → reproducible keys + signatures, so re-running
// this regenerates byte-identical receipts.v1.json. Run: node generate.mjs
import crypto from 'node:crypto';
import { writeFileSync } from 'node:fs';

const canon = (v: any): string => v === null || v === undefined ? JSON.stringify(v)
  : Array.isArray(v) ? `[${v.map(canon).join(',')}]`
    : typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',')}}`
      : JSON.stringify(v);
const sha = (s: string): string => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const hashPair = (a: string, b: string): string => { const s = [a, b].sort(); return sha(s[0] + s[1]); };

// Deterministic Ed25519 keypair from a fixed 32-byte seed (PKCS8 DER prefix + seed).
const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
interface KeyPair {
  priv: crypto.KeyObject;
  pub: string;
}

function keyFromSeed(byte: number): KeyPair {
  const priv = crypto.createPrivateKey({ key: Buffer.concat([PKCS8, Buffer.alloc(32, byte)]), format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(priv as any).export({ type: 'spki', format: 'der' }).toString('base64url');
  return { priv, pub };
}
const KEY = keyFromSeed(0xA1);        // the canonical signer
const OTHER = keyFromSeed(0xB2);      // an unrelated key (wrong-key vector)
const sign = (payload: any, k: KeyPair = KEY): string => crypto.sign(null, Buffer.from(canon(payload), 'utf8'), k.priv).toString('base64url');
const receipt = (payload: any, extra: any = {}): any => ({ '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value: sign(payload) }, ...extra });

// A valid Merkle anchor for a receipt: leaf folds through one sibling to the root.
const leaf = sha('ep-leaf-0001');
const sibling = sha('ep-sibling-0001');
const root = hashPair(leaf, sibling);
const goodAnchor = { leaf_hash: leaf, merkle_proof: [{ hash: sibling, position: 'right' }], merkle_root: root };

// EP-MERKLE-v2: domain-separated (0x00 leaf / 0x01 branch) + positional, with the
// leaf bound to the receipt payload. leafV2 = SHA-256(0x00 || canon(payload)),
// branchV2 = SHA-256(0x01 || leftHex || rightHex).
const shaBytes = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const leafV2 = (canonStr) => shaBytes(Buffer.concat([Buffer.from([0x00]), Buffer.from(canonStr, 'utf8')]));
const branchV2 = (l, r) => shaBytes(Buffer.concat([Buffer.from([0x01]), Buffer.from(l, 'utf8'), Buffer.from(r, 'utf8')]));

const V: any[] = [];
const add = (id: string, description: string, expectValid: boolean, reason: any, public_key: string, document: any) =>
  V.push({ id, description, expect: { valid: expectValid }, ...(reason ? { reason } : {}), public_key, document });

// ── ACCEPT class ────────────────────────────────────────────────────────────
add('accept_minimal', 'Minimal valid receipt', true, null, KEY.pub,
  receipt({ receipt_id: 'tr_min', issuer: 'ep:demo', created_at: '2026-06-11T00:00:00Z' }));

add('accept_nested_context', 'Deeply nested payload — recursive canonicalization must match across implementations', true, null, KEY.pub,
  receipt({
    receipt_id: 'tr_nested', action_type: 'large_payment_release',
    context: { amount: 82000, currency: 'USD', change: { after_bank_hash: 'b'.repeat(64), fields: ['routing', 'account'] }, risk_signals: ['new_destination', 'after_hours'] },
    issued_at: '2026-06-09T17:21:05.000Z',
  }));

// Key-order-independence: sign one object, present the SAME logical payload with keys reversed.
{
  const logical = { receipt_id: 'tr_order', a: 1, z: 26, nested: { y: 2, b: 3 } };
  const sig = sign(logical);
  const reordered = { nested: { b: 3, y: 2 }, z: 26, a: 1, receipt_id: 'tr_order' };
  add('accept_key_order_independent', 'Reordered keys verify identically (canonical JSON is order-independent)', true, null, KEY.pub,
    { '@version': 'EP-RECEIPT-v1', payload: reordered, signature: { algorithm: 'Ed25519', value: sig } });
}

// A legacy EP-MERKLE-v1 (sorted-pair, unbound) anchor is REFUSED by default:
// production requires v2. The positive Merkle path is covered by
// accept_with_merkle_anchor_v2 below; this stays a reject so the generator and
// the verifier agree (regenerating must never relabel it accept).
add('reject_legacy_v1_anchor_by_default', 'A legacy EP-MERKLE-v1 (sorted-pair, unbound) anchor is refused by default, production requires v2. Verifiable only via an explicit allowLegacyMerkle opt-in (see the per-language unit tests).', false, null, KEY.pub,
  receipt({ receipt_id: 'tr_anchored', issuer: 'ep:demo' }, { anchor: goodAnchor }));

// EP-MERKLE-v2 vectors (domain-separated + payload-bound leaf). All three
// reference verifiers MUST agree on these.
{
  const v2Payload = { receipt_id: 'tr_anchored_v2', issuer: 'ep:demo' };
  const v2Leaf = leafV2(canon(v2Payload));
  const v2Sibling = sha('ep-sibling-v2-0001');
  const v2Root = branchV2(v2Leaf, v2Sibling); // this leaf is left, sibling right
  const goodAnchorV2 = { alg: 'EP-MERKLE-v2', leaf_hash: v2Leaf, merkle_proof: [{ hash: v2Sibling, position: 'right' }], merkle_root: v2Root };
  add('accept_with_merkle_anchor_v2', 'Valid receipt with a v2 domain-separated, payload-bound Merkle anchor', true, null, KEY.pub,
    receipt(v2Payload, { anchor: goodAnchorV2 }));
  // Self-binding: a v2 anchor whose leaf_hash is NOT SHA-256(0x00||canon(payload)) is refused.
  // This one's Merkle PATH is also invalid (sha('not-the-real-leaf') does not fold to v2Root),
  // so it exercises the reject but cannot ISOLATE the payload-binding self-check: a verifier that
  // skipped the binding check and only folded the path would still refuse it.
  add('reject_v2_unbound_leaf', 'v2 anchor leaf_hash not bound to the receipt payload is refused', false, 'anchor_leaf_unbound', KEY.pub,
    receipt({ receipt_id: 'tr_v2_unbound', issuer: 'ep:demo' }, { anchor: { alg: 'EP-MERKLE-v2', leaf_hash: sha('not-the-real-leaf'), merkle_proof: [{ hash: v2Sibling, position: 'right' }], merkle_root: v2Root } }));
  // Isolating variant (lifted anchor): reuse accept_with_merkle_anchor_v2's OWN valid anchor
  // (v2Leaf folds through v2Sibling to v2Root — a genuinely valid Merkle path) but attach it to a
  // DIFFERENT receipt. leaf_hash is therefore proof-valid yet bound to another payload, so a
  // path-only verifier ACCEPTS while a conformant one refuses on the leaf==SHA-256(0x00||canon(THIS
  // payload)) self-check. This is the vector that demonstrates the binding axis rather than arguing
  // it (unbound-but-otherwise-proof-valid); reject_v2_unbound_leaf above conflates it with a bad path.
  add('reject_v2_lifted_anchor_valid_path', 'v2 anchor with a VALID Merkle path whose leaf is bound to a DIFFERENT receipt (a lifted anchor) is refused — the leaf must equal SHA-256(0x00||canon(payload)) of THIS receipt, so a proof-valid but unbound anchor is rejected on the self-check alone', false, 'anchor_leaf_unbound', KEY.pub,
    receipt({ receipt_id: 'tr_v2_lifted_anchor', issuer: 'ep:demo' }, { anchor: { alg: 'EP-MERKLE-v2', leaf_hash: v2Leaf, merkle_proof: [{ hash: v2Sibling, position: 'right' }], merkle_root: v2Root } }));
}

// ── REJECT class (each targets one invariant) ────────────────────────────────
add('reject_unsupported_version', 'Unknown document version is refused', false, 'unsupported_version', KEY.pub,
  { '@version': 'EP-RECEIPT-v2', payload: { receipt_id: 'tr_v2' }, signature: { algorithm: 'Ed25519', value: sign({ receipt_id: 'tr_v2' }) } });

add('reject_missing_signature', 'Missing signature value is refused', false, 'missing_signature', KEY.pub,
  { '@version': 'EP-RECEIPT-v1', payload: { receipt_id: 'tr_nosig' }, signature: { algorithm: 'Ed25519' } });

{
  const payload = { receipt_id: 'tr_tamper', context: { amount: 82000 } };
  const doc = receipt(payload);
  doc.payload = { receipt_id: 'tr_tamper', context: { amount: 820000 } }; // mutate after signing
  add('reject_tampered_payload', 'Payload mutated after signing — signature no longer matches', false, 'tampered_payload', KEY.pub, doc);
}

{
  // Parameter binding, deep: approve a payment to bank A, then present the SAME
  // receipt with the destination bank swapped. Because canonicalization is
  // recursive, mutating a NESTED action parameter (the payee bank hash) breaks
  // the signature — you cannot approve one destination and execute another.
  const payload = {
    receipt_id: 'tr_param', action_type: 'large_payment_release',
    context: { amount: 82000, currency: 'USD', change: { after_bank_hash: 'a'.repeat(64), fields: ['routing', 'account'] } },
  };
  const doc = receipt(payload);
  doc.payload = { ...payload, context: { ...payload.context, change: { after_bank_hash: 'e'.repeat(64), fields: ['routing', 'account'] } } };
  add('reject_tampered_nested_param', 'A nested action parameter (destination bank) was swapped after signing — recursive canonicalization binds every parameter, so the signature no longer matches', false, 'tampered_payload', KEY.pub, doc);
}

add('reject_wrong_key', 'Valid signature, but verified against an unrelated public key', false, 'wrong_key', OTHER.pub,
  receipt({ receipt_id: 'tr_wrongkey', issuer: 'ep:demo' }));

add('reject_malformed_signature', 'Signature value is not a valid signature', false, 'malformed_signature', KEY.pub,
  { '@version': 'EP-RECEIPT-v1', payload: { receipt_id: 'tr_bad' }, signature: { algorithm: 'Ed25519', value: 'bm90LWEtc2lnbmF0dXJl' } });

add('reject_tampered_anchor', 'Receipt signature is valid but the Merkle proof does not reconstruct the claimed root', false, 'tampered_anchor', KEY.pub,
  receipt({ receipt_id: 'tr_badanchor', issuer: 'ep:demo' }, { anchor: { leaf_hash: leaf, merkle_proof: [{ hash: sha('evil-sibling'), position: 'right' }], merkle_root: root } }));

// Whether there is an anchor is decided by the member alone. Absent and null mean
// that there is none; anything else has to be complete. A verifier that skips an
// incomplete anchor reports the receipt as if its issuer had never claimed one.
add('accept_null_anchor', 'anchor: null means that the receipt has no anchor', true, null, KEY.pub,
  receipt({ receipt_id: 'tr_null_anchor', issuer: 'ep:demo' }, { anchor: null }));
{
  const payload = { receipt_id: 'tr_incomplete_anchor', issuer: 'ep:demo' };
  const complete = { alg: 'EP-MERKLE-v2', leaf_hash: leafV2(canon(payload)), merkle_proof: [], merkle_root: leafV2(canon(payload)) };
  const { merkle_root: _root, ...withoutRoot } = complete;
  add('reject_anchor_with_empty_leaf_hash', 'The anchor is present but its leaf_hash is empty. An incomplete anchor is refused, not skipped', false, 'anchor_incomplete', KEY.pub,
    receipt(payload, { anchor: { ...complete, leaf_hash: '' } }));
  add('reject_anchor_without_merkle_root', 'The anchor is present but has no merkle_root. An incomplete anchor is refused, not skipped', false, 'anchor_incomplete', KEY.pub,
    receipt(payload, { anchor: withoutRoot }));
  add('reject_empty_anchor_object', 'The anchor is an empty object. Only an absent or null anchor means that there is none', false, 'anchor_incomplete', KEY.pub,
    receipt(payload, { anchor: {} }));
}

// A v2 anchor whose leaf is right still has to lead to the root it names, within
// the 20 steps the format allows. (reject_tampered_anchor above is a legacy anchor,
// which is refused before its proof is looked at.)
{
  const payload = { receipt_id: 'tr_v2_wrong_proof', issuer: 'ep:demo' };
  const own = leafV2(canon(payload));
  const siblings = Array.from({ length: 21 }, (_, i) => sha(`ep-sibling-v2-${i}`));
  add('reject_v2_anchor_that_does_not_reach_its_root', 'The leaf of the v2 anchor belongs to this receipt, but its proof leads to another root', false, 'tampered_anchor', KEY.pub,
    receipt(payload, { anchor: { alg: 'EP-MERKLE-v2', leaf_hash: own, merkle_proof: [{ hash: siblings[0], position: 'right' }], merkle_root: branchV2(own, siblings[1]) } }));
  add('reject_v2_anchor_with_21_steps', 'Every step of the v2 proof is right, but there are 21 of them and the format allows 20', false, 'anchor_too_long', KEY.pub,
    receipt(payload, { anchor: { alg: 'EP-MERKLE-v2', leaf_hash: own, merkle_proof: siblings.map((hash) => ({ hash, position: 'right' })), merkle_root: siblings.reduce(branchV2, own) } }));
}

// `position` decides the order of the two children of a branch, and they are hashed
// as hex text. accept_with_merkle_anchor_v2 cannot show the order: its one sibling
// is on the right and also sorts last, so a verifier that sorts the pair passes it.
{
  const payload = { receipt_id: 'tr_v2_two_steps', issuer: 'ep:demo' };
  const own = leafV2(canon(payload));
  const proof = [
    { hash: sha('ep-sibling-v2-left'), position: 'left' },
    { hash: sha('ep-sibling-v2-right'), position: 'right' },
  ];
  type Branch = (left: string, right: string) => string;
  const fold = (branch: Branch): string => proof.reduce((node, { hash, position }) => (
    position === 'left' ? branch(hash, node) : branch(node, hash)), own);
  const sorted = (branch: Branch): Branch => (left, right) => (left < right ? branch(left, right) : branch(right, left));
  const rawBytes: Branch = (left, right) => shaBytes(Buffer.concat([Buffer.from([0x01]), Buffer.from(left, 'hex'), Buffer.from(right, 'hex')]));
  const root = fold(branchV2);
  // The vector is worth something only while no other reading gives the same root.
  const otherReadings = [hashPair, sorted(branchV2), rawBytes, sorted(rawBytes), (left: string, right: string) => branchV2(right, left)].map(fold);
  if (proof[0].hash < own || proof[1].hash > branchV2(proof[0].hash, own) || otherReadings.includes(root)) {
    throw new Error('accept_v2_anchor_with_two_steps_in_position_order: position order and sorted order must differ in both steps');
  }
  add('accept_v2_anchor_with_two_steps_in_position_order', 'A v2 anchor with two proof steps. The first sibling is on the left although it sorts after the leaf, the second on the right although it sorts before the node it joins. Each branch is SHA-256(0x01 || left || right), where left and right are the 64 lowercase hex characters of the two children as UTF-8. Sorting each pair, as a legacy anchor does, leads to another root, and so does hashing the 32 raw bytes of each child', true, null, KEY.pub,
    receipt(payload, { anchor: { alg: 'EP-MERKLE-v2', leaf_hash: own, merkle_proof: proof, merkle_root: root } }));
}

// Numbers outside the canonicalization profile are tested in canonicalization.v1.json,
// as raw text: a suite that held such a number could not be canonicalized itself,
// and evaluators do that to pin it by digest.

// signature.algorithm is not covered by the signature, so a verifier has to
// compare it with the one algorithm this version defines.
{
  const doc = receipt({ receipt_id: 'tr_other_algorithm', issuer: 'ep:demo' });
  doc.signature.algorithm = 'ES256';
  add('reject_other_signature_algorithm_label', 'A genuine Ed25519 signature that is labelled ES256. EP-RECEIPT-v1 defines Ed25519 only', false, 'unsupported_signature_algorithm', KEY.pub, doc);
}

const out = {
  suite: 'EP-RECEIPT-v1',
  vectors_version: '1.0.0',
  description: 'Canonical cross-language conformance vectors for the EMILIA Protocol authorization-receipt format (EP-RECEIPT-v1). An EP-conformant verifier MUST return expect.valid for every vector. Used to prove the JS, Python, and Go reference verifiers agree.',
  algorithm: { signature: 'Ed25519', canonicalization: 'recursive key-sorted JSON (RFC 8785-style)', anchor: 'EP-MERKLE-v2 (domain-separated SHA-256, leaf bound to the payload)' },
  count: V.length,
  vectors: V,
};
writeFileSync(new URL('./receipts.v1.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote receipts.v1.json — ${V.length} vectors (${V.filter(v => v.expect.valid).length} accept, ${V.filter(v => !v.expect.valid).length} reject)`);
