// SPDX-License-Identifier: Apache-2.0
// Generator for executable EP §6.2 Trust Receipt conformance vectors. Mints REAL
// receipts via packages/issue (Class-A WebAuthn signoff + Ed25519 log checkpoint +
// Merkle inclusion), so JS, Python, and Go verify the SAME bytes identically.
// Keys and signatures are random. A vector whose id is already in the file is
// therefore kept as it is, byte for byte; delete it from the file to mint it anew.
// Run: node generate-trustreceipt.mjs
import crypto from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import {
  actionHash, buildContexts, buildReceiptAnchorV2, collectSignoffs,
  assembleAuthorizationReceipt, assembleAuthorizationReceiptLegacyV1,
  policyHash as computePolicyHash, generateEd25519KeyPair,
  softwareSignerFromPrivateKey,
} from '../../packages/issue/index.js';
import { canonicalize } from '../../packages/verify/index.js';

const ISSUED_AT = '2026-06-13T11:00:00.000Z';
const EXPIRES_AT = '2026-06-13T18:00:00.000Z';
const COMMITTED_AT = '2026-06-13T11:30:00.000Z';
const FLAG_UP = 0x01; const FLAG_UV = 0x04;

function newP256() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { privateKey, publicKeyB64u: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
}
interface Ceremony {
  type?: string;
  rpId?: string;
  origin?: string;
  flags?: number;
}
/**
 * @param {{ approverKeyId: string, privateKey: import('node:crypto').KeyObject, signedAt: string, crossOrigin?: boolean, ceremony?: Ceremony }} args
 * @returns {import('../../packages/issue/index.js').Signer}
 */
function classASigner({ approverKeyId, privateKey, signedAt, crossOrigin = false, ceremony = {} as Ceremony }) {
  const { type = 'webauthn.get', rpId = 'rp', origin = 'https://test.emilia', flags = FLAG_UP | FLAG_UV } = ceremony;
  return {
    approverKeyId, keyClass: 'A' as const, signedAt,
    signWebAuthn: (digest) => {
      const cd = Buffer.from(JSON.stringify({ type, challenge: Buffer.from(digest).toString('base64url'), origin, crossOrigin }), 'utf8');
      const ad = Buffer.concat([crypto.createHash('sha256').update(rpId).digest(), Buffer.from([flags]), Buffer.from([0, 0, 0, 1])]);
      const signed = Buffer.concat([ad, crypto.createHash('sha256').update(cd).digest()]);
      return { authenticator_data: ad.toString('base64url'), client_data_json: cd.toString('base64url'), signature: crypto.sign('sha256', signed, privateKey).toString('base64url') };
    },
  };
}

interface MintOptions {
  legacy?: boolean;
  downgradeClassA?: boolean;
  crossOrigin?: boolean;
  decision?: string;
}

async function mint(actionParams: Record<string, unknown>, { legacy = false, downgradeClassA = false, crossOrigin = false, decision }: MintOptions = {}) {
  const action = { action_type: 'payment.release', policy_id: 'pol:test', initiator: 'ep:agent:1', params: actionParams };
  const logKp = generateEd25519KeyPair();
  const contexts = buildContexts({ action, policyHash: computePolicyHash({ policy_id: action.policy_id }), approvers: ['ep:approver:dir'], requiredApprovals: 1, issuedAt: ISSUED_AT, expiresAt: EXPIRES_AT });
  if (decision !== undefined) {
    // `decision` is a synthetic test-only field (signed-denial vector), not part of
    // the real AuthorizationContext shape — local cast only, no runtime change.
    for (const context of contexts) (context as any).decision = decision;
  }

  // Downgrade-attack construction: the signoff is a bare Ed25519 Class-B software
  // signature (NO WebAuthn), but the verifier PINS the same key as Class-A. A
  // verifier that lets the attacker-declared signoff key_class win would take the
  // Class-B path and accept the bare signature; the correct rule is that the
  // PINNED key class is authoritative, forcing the Class-A WebAuthn path, which
  // finds no assertion and rejects. See index.js verifyTrustReceipt.
  let signoffs; let approverPublicKeyB64u; let pinnedKeyClass;
  if (downgradeClassA) {
    const edKp = generateEd25519KeyPair();
    signoffs = await collectSignoffs(contexts, [softwareSignerFromPrivateKey({
      privateKey: edKp.privateKey, approverKeyId: 'ep:key:dir#1', signedAt: ISSUED_AT, keyClass: 'B',
    })]);
    approverPublicKeyB64u = edKp.publicKeyB64u;
    pinnedKeyClass = 'A'; // pinned Class-A; the signoff declares 'B' with a bare signature
  } else {
    const kp = newP256();
    signoffs = await collectSignoffs(contexts, [classASigner({ approverKeyId: 'ep:key:dir#1', signedAt: ISSUED_AT, privateKey: kp.privateKey, crossOrigin })]);
    approverPublicKeyB64u = kp.publicKeyB64u;
    pinnedKeyClass = 'A';
  }
  const assemble = legacy ? assembleAuthorizationReceiptLegacyV1 : assembleAuthorizationReceipt;
  const receipt = assemble({ receiptId: `ep:receipt:${crypto.randomBytes(8).toString('base64url')}`, action, contexts, signoffs, committedAt: COMMITTED_AT, log: { privateKey: logKp.privateKey, logKeyId: 'ep:log:test#1' } });
  const verification = { approver_keys: { 'ep:key:dir#1': { approver_id: 'ep:approver:dir', public_key: approverPublicKeyB64u, key_class: pinnedKeyClass, valid_from: '2026-01-01T00:00:00Z', valid_to: '2036-01-01T00:00:00Z' } }, log_public_key: logKp.publicKeyB64u, rp_id: 'rp', allowed_origins: ['https://test.emilia'] };
  return { receipt, verification, logPrivateKey: logKp.privateKey };
}

const V: any[] = [];
const add = (id: string, expectValid: boolean, trust_receipt: any, verification: any, verify_opts?: any) =>
  V.push({ id, expect: { valid: expectValid }, trust_receipt, verification, ...(verify_opts ? { verify_opts } : {}) });

const valid = await mint({ amount: 82000, currency: 'USD' });
add('accept_valid_receipt', true, valid.receipt, valid.verification);

{ // A compromised key is terminal even when the stolen key backdates issued_at.
  const m = await mint({ amount: 82000, currency: 'USD' });
  Object.assign(m.verification.approver_keys['ep:key:dir#1'], {
    compromised_at: '2026-06-13T11:15:00Z',
  });
  add('reject_terminal_compromised_key', false, m.receipt, m.verification);
}

{ // A relying-party clock refuses presenter-claimed issuance too far in the future.
  const m = await mint({ amount: 82000, currency: 'USD' });
  add('reject_future_issued_at_against_verifier_clock', false, m.receipt, m.verification, {
    now: '2026-06-13T10:00:00Z',
  });
}

{ // A denial is genuine signed decision evidence, but it is not authorization.
  // Every cryptographic and temporal check is valid; only approval/quorum fails.
  const m = await mint({ amount: 82000, currency: 'USD' }, { decision: 'denied' });
  add('reject_signed_denial_as_authorization', false, m.receipt, m.verification);
}

{
  const m = await mint({ amount: 82000, currency: 'USD' }, { crossOrigin: true });
  add('reject_cross_origin_ceremony', false, m.receipt, m.verification, {
    rpId: 'rp', allowedOrigins: ['https://test.emilia'],
  });
}

{ // tamper an action parameter after signing → recomputed action_hash mismatch
  const m = await mint({ amount: 82000, currency: 'USD' });
  m.receipt.action = { ...m.receipt.action, params: { amount: 820000, currency: 'USD' } };
  add('reject_tampered_action', false, m.receipt, m.verification);
}
{ // verifier pins a DIFFERENT log key → checkpoint signature fails
  const m = await mint({ amount: 82000, currency: 'USD' });
  m.verification.log_public_key = generateEd25519KeyPair().publicKeyB64u;
  add('reject_wrong_log_key', false, m.receipt, m.verification);
}
{ // tamper the Merkle inclusion path → inclusion proof fails
  const m = await mint({ amount: 82000, currency: 'USD' });
  if (m.receipt.log_proof?.inclusion_path?.[0]) {
    m.receipt.log_proof.inclusion_path[0].hash = crypto.createHash('sha256').update('evil').digest('hex');
  } else {
    m.receipt.log_proof = { ...m.receipt.log_proof, inclusion_path: [{ hash: crypto.createHash('sha256').update('evil').digest('hex'), position: 'right' }] };
  }
  add('reject_broken_inclusion', false, m.receipt, m.verification);
}
{ // §6.2 migration: a v2 receipt is accepted (alg == EP-MERKLE-v2 by default)
  const m = await mint({ amount: 500, currency: 'USD' });
  if (m.receipt.log_proof.alg !== 'EP-MERKLE-v2') throw new Error('expected v2 anchor from default issuance');
  add('accept_v2_inclusion', true, m.receipt, m.verification);
}
{ // legacy v1 anchor is REFUSED by default (no allowLegacyMerkle) — the core fix
  const m = await mint({ amount: 500, currency: 'USD' }, { legacy: true });
  if (m.receipt.log_proof.alg) throw new Error('legacy v1 must not carry a v2 alg marker');
  add('reject_legacy_v1_by_default', false, m.receipt, m.verification);
}
{ // same legacy v1 anchor VERIFIES when the caller explicitly opts in
  const m = await mint({ amount: 500, currency: 'USD' }, { legacy: true });
  add('accept_legacy_v1_when_opted_in', true, m.receipt, m.verification, { allowLegacyMerkle: true });
}
{ // I-JSON gate: a non-representable number in signed material is rejected fail-closed
  const m = await mint({ amount: 82000, currency: 'USD' });
  (m.receipt.action.params as any).rate = 1e-7; // outside the EP canonicalization profile
  m.receipt.action_hash = `sha256:${crypto.createHash('sha256').update('x').digest('hex')}`;
  add('reject_non_canonicalizable_number', false, m.receipt, m.verification);
}
{ // empty-path degenerate: an empty inclusion_path folds to leaf == root, which is
  // only a true inclusion statement for a SINGLE-LEAF tree. The checkpoint here is
  // RE-SIGNED with the real log key after forging tree_size, so the ONLY refusing
  // check is the empty-path rule: a verifier WITHOUT the rule would accept this
  // receipt as "included" in a claimed 4-leaf tree whose root merely repeats the
  // leaf hash. Must refuse: "empty inclusion_path requires checkpoint tree_size 1".
  const m = await mint({ amount: 82000, currency: 'USD' });
  if (m.receipt.log_proof.inclusion_path.length !== 0) throw new Error('expected single-leaf receipt (empty inclusion_path)');
  const cp: { tree_size: number, root_hash: string, log_key_id: string, log_signature?: string } = { ...m.receipt.log_proof.checkpoint };
  delete cp.log_signature;
  cp.tree_size = 4;
  const log_signature = crypto.sign(null, crypto.createHash('sha256').update(canonicalize(cp), 'utf8').digest(), m.logPrivateKey).toString('base64url');
  m.receipt.log_proof.checkpoint = { ...cp, log_signature };
  add('reject_empty_path_tree_size_not_1', false, m.receipt, m.verification);
}
{ // empty-path degenerate: a single-leaf tree has exactly one index, 0. leaf_index
  // sits OUTSIDE the signed checkpoint, so this mutation leaves every signature
  // valid — only the empty-path rule refuses. Must refuse:
  // "empty inclusion_path requires leaf_index 0 in a single-leaf tree".
  const m = await mint({ amount: 82000, currency: 'USD' });
  if (m.receipt.log_proof.inclusion_path.length !== 0) throw new Error('expected single-leaf receipt (empty inclusion_path)');
  m.receipt.log_proof.leaf_index = 1;
  add('reject_empty_path_nonzero_leaf_index', false, m.receipt, m.verification);
}
{ // Class-A downgrade: the pinned key entry is Class-A, but the signoff declares
  // key_class:'B' and carries only a bare Ed25519 signature (no WebAuthn). The
  // PINNED class is authoritative, so the verifier MUST take the Class-A WebAuthn
  // path, find no assertion, and reject. A verifier that let the attacker-declared
  // signoff key_class win would accept the bare signature — the downgrade this
  // vector locks out. Every OTHER check (action_hash, commitments, inclusion,
  // checkpoint, windows) is intact; the ONLY refusing check is signoff_signatures.
  const m = await mint({ amount: 82000, currency: 'USD' }, { downgradeClassA: true });
  if (m.receipt.signoffs[0].key_class !== 'B') throw new Error('expected signoff to declare key_class B');
  if (m.receipt.signoffs[0].webauthn) throw new Error('expected a bare (non-WebAuthn) Class-B signoff');
  if (m.verification.approver_keys['ep:key:dir#1'].key_class !== 'A') throw new Error('expected the pinned key to be Class-A');
  add('reject_pinned_class_a_bare_signature_downgrade', false, m.receipt, m.verification);
}
{ // Class-A escalation: the pinned directory intentionally carries no class,
  // while the presenter declares A and supplies a WebAuthn-shaped assertion.
  // Unclassified means Class B; a document can never classify its own key.
  const m = await mint({ amount: 82000, currency: 'USD' });
  delete (/** @type {{ key_class?: string }} */ (m.verification.approver_keys['ep:key:dir#1'])).key_class;
  if (m.receipt.signoffs[0].key_class !== 'A') throw new Error('expected presenter-declared Class-A signoff');
  add('reject_presenter_class_a_escalation_when_pin_unclassified', false, m.receipt, m.verification);
}

// ── One safety rule per vector ──────────────────────────────────────────────
// Each receipt below is complete, signed and logged, and breaks exactly one rule
// of the verification algorithm (draft-schrock-ep-authorization-receipts, Section
// 7.3). `failure_class` is the check the rule belongs to, by the name it has in
// the result of all three verifiers. Their tests pin that no other check fails,
// except that without a valid signoff there is nothing left to count (`sod`) or
// to date (`windows`). A verifier that lost the rule accepts the vector, so the
// suite notices.
const DIR = 'ep:approver:dir';
const CFO = 'ep:approver:cfo';
const CRO = 'ep:approver:cro';
const APPROVED = { amount: 82000, currency: 'USD' };
const SIGNED_AT = '2026-06-13T11:05:00.000Z';
const PINNED_CEREMONY = { rpId: 'rp', allowedOrigins: ['https://test.emilia'] };

interface RuleOptions {
  asked?: string[];                      // people asked to approve, one context each
  keysOf?: string[];                     // whose key signs each seat; seats left over stay unsigned
  required?: number;                     // required_approvals
  initiator?: string;
  carriedOut?: Record<string, unknown>;  // action parameters in the receipt, when they are not the approved ones
  signedAt?: string;
  committedAt?: string;
  earlierEntries?: string[];             // leaf hashes (hex) that were in the log before this receipt
  ceremony?: Ceremony;
  contexts?: (contexts: any[]) => void;  // a change made before anybody signs
  signoffs?: (signoffs: any[], contexts: any[], signers: any[]) => void | Promise<void>;  // before the receipt is logged
  receipt?: (receipt: any) => void;      // before the receipt is logged
  logged?: (receipt: any) => void;       // after the receipt was logged
  pins?: (approverKeys: Record<string, any>) => void;  // what the verifier trusts
  verifyOpts?: Record<string, unknown>;
}

async function mintForRule({
  asked = [DIR], keysOf = asked, required = asked.length, initiator = 'ep:agent:1', carriedOut = APPROVED,
  signedAt = SIGNED_AT, committedAt = COMMITTED_AT, earlierEntries, ceremony, contexts: changeContexts, signoffs: changeSignoffs,
  receipt: changeReceipt, logged: changeLogged, pins: changePins, verifyOpts,
}: RuleOptions = {}) {
  const approved = { action_type: 'payment.release', policy_id: 'pol:test', initiator, params: APPROVED };
  const contexts = buildContexts({ action: approved, policyHash: computePolicyHash({ policy_id: approved.policy_id }), approvers: asked, requiredApprovals: required, issuedAt: ISSUED_AT, expiresAt: EXPIRES_AT });
  changeContexts?.(contexts);

  const approverKeys: Record<string, any> = {};
  const signers = keysOf.map((person) => {
    const name = person.replace('ep:approver:', 'ep:key:');
    let generation = 1;
    while (approverKeys[`${name}#${generation}`]) generation += 1;
    const { privateKey, publicKeyB64u } = newP256();
    approverKeys[`${name}#${generation}`] = { approver_id: person, public_key: publicKeyB64u, key_class: 'A', valid_from: '2026-01-01T00:00:00Z', valid_to: '2036-01-01T00:00:00Z' };
    return classASigner({ approverKeyId: `${name}#${generation}`, privateKey, signedAt, ceremony });
  });
  const signoffs = await collectSignoffs(contexts.slice(0, signers.length), signers);
  await changeSignoffs?.(signoffs, contexts, signers);

  const logKp = generateEd25519KeyPair();
  const receipt: any = assembleAuthorizationReceipt({ receiptId: `ep:receipt:${crypto.randomBytes(8).toString('base64url')}`, action: { ...approved, params: carriedOut }, contexts, signoffs, committedAt, log: { privateKey: logKp.privateKey, logKeyId: 'ep:log:test#1', priorLeaves: earlierEntries } });
  if (changeReceipt) {
    changeReceipt(receipt);
    const { log_proof: { checkpoint: { log_signature: _replaced, ...checkpoint } }, ...entry } = receipt;
    const { leaf_hash, merkle_root } = buildReceiptAnchorV2(entry);
    checkpoint.root_hash = `sha256:${merkle_root}`;
    receipt.log_proof.leaf_hash = `sha256:${leaf_hash}`;
    receipt.log_proof.checkpoint = { ...checkpoint, log_signature: crypto.sign(null, crypto.createHash('sha256').update(canonicalize(checkpoint), 'utf8').digest(), logKp.privateKey).toString('base64url') };
  }
  changeLogged?.(receipt);
  changePins?.(approverKeys);
  return {
    trust_receipt: receipt,
    verification: { approver_keys: approverKeys, log_public_key: logKp.publicKeyB64u, rp_id: 'rp', allowed_origins: ['https://test.emilia'] },
    ...(verifyOpts ? { verify_opts: verifyOpts } : {}),
  };
}

const addAccept = async (id: string, description: string, options: RuleOptions) =>
  V.push({ id, description, expect: { valid: true }, ...await mintForRule(options) });
const addReject = async (id: string, failure_class: string, description: string, options: RuleOptions) =>
  V.push({ id, description, failure_class, expect: { valid: false }, ...await mintForRule(options) });

await addAccept('accept_two_of_two_approvals', 'Two approvals are required and two different people gave them. The vectors with two approvers below differ from this one in a single point.', { asked: [DIR, CFO] });
await addAccept('accept_two_of_three_approvals', 'Three people were asked, two approvals are required and two were given. The third context stays unsigned, and that is allowed.', { asked: [DIR, CFO, CRO], keysOf: [DIR, CFO], required: 2 });

// Every receipt above is alone in its log, so its inclusion_path is empty. Here
// other entries came first. The keys are random, so mint until both siblings, which
// are on the left, also sort last: only then does sorting a pair change the root.
{
  const sha256hex = (data: string | Buffer): string => crypto.createHash('sha256').update(data).digest('hex');
  const branch = (left: string, right: string): string => sha256hex(Buffer.concat([Buffer.from([0x01]), Buffer.from(left, 'utf8'), Buffer.from(right, 'utf8')]));
  const earlierEntries = ['first', 'second', 'third'].map((entry) => sha256hex(`ep-log-entry-${entry}`));
  let minted: any;
  let steps: any[];
  let leaf: string;
  do {
    minted = await mintForRule({ earlierEntries });
    steps = minted.trust_receipt.log_proof.inclusion_path;
    leaf = minted.trust_receipt.log_proof.leaf_hash.replace('sha256:', '');
    if (steps.length !== 2 || steps.some(({ position }) => position !== 'left')) throw new Error('expected two steps with the sibling on the left');
  } while (steps[0].hash < leaf || steps[1].hash < branch(steps[0].hash, leaf));
  V.push({
    id: 'accept_receipt_in_a_log_with_earlier_entries',
    description: 'Three entries were logged before this receipt, so its inclusion_path has two steps. Both siblings are on the left although they sort after the node they join. Each branch is SHA-256(0x01 || left || right), where left and right are the 64 lowercase hex characters of the two children as UTF-8, without a sha256: prefix. Sorting each pair leads to another root, and so does hashing the 32 raw bytes of each child.',
    expect: { valid: true },
    ...minted,
  });
}

// Step 1: the action hash belongs to the action.
await addReject('reject_action_hash_of_another_action', 'action_hash', 'The receipt states the hash of another action than the one it carries.', {
  receipt: (receipt) => { receipt.action_hash = actionHash({ ...receipt.action, params: { ...APPROVED, amount: 820000 } }); },
});

// Step 2: every context commits to this action, to one and the same policy, and
// to a person.
await addReject('reject_approval_of_another_action', 'context_commitments', 'The director approved 82,000 USD. The receipt says that 820,000 USD were released.', {
  carriedOut: { ...APPROVED, amount: 820000 },
});
await addReject('reject_approvals_under_different_policies', 'context_commitments', 'Two people approved the same action, but each under another policy.', {
  asked: [DIR, CFO], contexts: ([, second]) => { second.policy_hash = computePolicyHash({ policy_id: 'pol:other' }); },
});
await addReject('reject_approval_without_a_policy', 'context_commitments', 'The signed context names no policy hash, so nobody can tell which rules the approval was given under.', {
  contexts: ([only]) => { delete only.policy_hash; },
});
await addReject('reject_context_that_names_nobody', 'context_commitments', 'One approval is required and the director gave it. A second, unsigned context does not say who was asked.', {
  asked: [DIR, CFO], keysOf: [DIR], required: 1, contexts: ([, second]) => { delete second.approver; },
});

// Step 3: every signoff is a signature over its own context, by the key of the
// person the context names, and that key was valid when the approval was issued.
await addReject('reject_approval_signed_with_another_persons_key', 'signoff_signatures', 'The context names the director. The signature is genuine, but it was made with the key that is pinned for the CFO.', {
  keysOf: [CFO],
});
await addReject('reject_pinned_key_that_names_nobody', 'signoff_signatures', 'The pinned entry of the key does not say whose key it is, so the signature shows nothing about the director.', {
  pins: (keys) => { delete keys['ep:key:dir#1'].approver_id; },
});
await addReject('reject_signature_of_another_key', 'signoff_signatures', 'The signoff names the pinned key of the director, but another key made the signature.', {
  pins: (keys) => { keys['ep:key:dir#1'].public_key = newP256().publicKeyB64u; },
});
await addReject('reject_signature_over_another_context', 'signoff_signatures', 'The director signed another request with the same key. That signature was copied into this approval.', {
  signoffs: async ([signoff], [context], signers) => {
    const [other] = await collectSignoffs([{ ...context, nonce: crypto.randomBytes(16).toString('base64url') }], signers);
    signoff.webauthn = other.webauthn;
    signoff.signature = other.signature;
  },
});
await addReject('reject_approver_key_not_yet_valid', 'signoff_signatures', 'The key was enrolled two minutes after the approval was issued. It was valid at signed_at, but issued_at decides.', {
  pins: (keys) => { keys['ep:key:dir#1'].valid_from = '2026-06-13T11:02:00Z'; },
});
await addReject('reject_approver_key_no_longer_valid', 'signoff_signatures', 'The validity of the key ended one second before the approval was issued.', {
  pins: (keys) => { keys['ep:key:dir#1'].valid_to = '2026-06-13T10:59:59Z'; },
});
await addReject('reject_unreadable_compromise_marker', 'signoff_signatures', 'The pinned entry marks the key as compromised, but the time cannot be read. The key counts as compromised all the same.', {
  pins: (keys) => { keys['ep:key:dir#1'].compromised_at = 'last Friday'; },
});
await addReject('reject_approval_without_user_presence', 'signoff_signatures', 'The authenticator reports that nobody was present when it signed.', { ceremony: { flags: FLAG_UV } });
await addReject('reject_approval_without_user_verification', 'signoff_signatures', 'The authenticator reports that it checked neither biometrics nor a PIN, so anybody holding the device could have signed.', { ceremony: { flags: FLAG_UP } });
await addReject('reject_passkey_registration_as_approval', 'signoff_signatures', 'The signed ceremony is the registration of a passkey, not the approval of an action.', { ceremony: { type: 'webauthn.create' } });
await addReject('reject_approval_made_for_another_relying_party', 'signoff_signatures', 'The passkey signed for another relying party than the one the verifier pins.', { ceremony: { rpId: 'other-rp' }, verifyOpts: PINNED_CEREMONY });
await addReject('reject_approval_made_on_another_origin', 'signoff_signatures', 'The approval was given on a page that is not among the origins the verifier allows.', { ceremony: { origin: 'https://other.example' }, verifyOpts: PINNED_CEREMONY });

// Every signoff has to verify, also one that is not needed for the count.
await addReject('reject_second_signoff_that_does_not_verify', 'signoff_signatures', 'One approval is required and the director gave it. The signature of the CFO beside it is not genuine.', {
  asked: [DIR, CFO], required: 1, pins: (keys) => { keys['ep:key:cfo#1'].public_key = newP256().publicKeyB64u; },
});
await addReject('reject_second_signoff_with_an_unknown_key', 'signoff_signatures', 'One approval is required and the director gave it. The signoff beside it names a key that the verifier has not pinned.', {
  asked: [DIR, CFO], required: 1, pins: (keys) => { delete keys['ep:key:cfo#1']; },
});
await addReject('reject_second_signoff_without_its_context', 'signoff_signatures', 'One approval is required and the director gave it. The signoff beside it belongs to a context that the receipt does not contain.', {
  asked: [DIR, CFO], required: 1, signoffs: (_signoffs, contexts) => { contexts.pop(); },
});

// Step 4: enough approvals, by different people, none of them the initiator.
await addReject('reject_self_approval_beside_second_approver', 'sod', 'Two approvals are required. One comes from the director, who asked for the action himself; only the other one comes from somebody else.', {
  asked: [DIR, CFO], initiator: DIR,
});
await addReject('reject_one_person_in_two_seats', 'sod', 'Two approvals are required. The director gave both, with two different keys that are both pinned for him.', {
  asked: [DIR, DIR],
});
await addReject('reject_fewer_approvals_than_required', 'sod', 'Two approvals are required and two people were asked. Only the director signed.', {
  asked: [DIR, CFO], keysOf: [DIR],
});
await addReject('reject_unknown_decision', 'sod', 'The director signed a context whose decision is "abstained". Only "approved", or no decision member at all, is an approval.', {
  contexts: ([only]) => { only.decision = 'abstained'; },
});

// Step 5: the log entry is the entry of this receipt.
await addReject('reject_receipt_id_changed_after_logging', 'inclusion', 'The receipt was logged and then given a new receipt_id. No approver signs that member, so only the log entry shows the change.', {
  logged: (receipt) => { receipt.receipt_id = `ep:receipt:${crypto.randomBytes(8).toString('base64url')}`; },
});

// Step 6: signing and committing both happened while the approval was valid.
await addReject('reject_approval_signed_after_it_expired', 'windows', 'The approval ran out at 18:00:00 and was signed one second later.', { signedAt: '2026-06-13T18:00:01.000Z' });
await addReject('reject_approval_signed_before_it_was_issued', 'windows', 'The approval was issued at 11:00:00, and signed_at is one second earlier.', { signedAt: '2026-06-13T10:59:59.000Z' });
await addReject('reject_commit_after_approval_expired', 'windows', 'The approval was signed in time and ran out at 18:00:00. The action was committed one second later.', { committedAt: '2026-06-13T18:00:01.000Z' });
await addReject('reject_commit_before_approval_was_issued', 'windows', 'The action was committed one second before the approval was issued, so it was approved after the fact.', { committedAt: '2026-06-13T10:59:59.000Z' });
await addReject('reject_missing_commit_time', 'windows', 'The receipt does not say when the action was committed, so nobody can tell whether the approval was still valid.', {
  receipt: (receipt) => { delete receipt.consumption.committed_at; },
});

const file = new URL('./trust-receipt.exec.v1.json', import.meta.url);
const published = new Map<string, any>((existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).vectors : []).map((vector: any) => [vector.id, vector]));
const vectors = V.map((vector) => published.get(vector.id) ?? vector);

const suite = {
  suite: 'EP-TRUST-RECEIPT-v1 (§6.2)',
  profile: 'Executable §6.2 Trust Receipt vectors (real Class-A WebAuthn + Ed25519 log checkpoint + Merkle inclusion). verifyTrustReceipt(receipt, {approverKeys, logPublicKey}) must return expect.valid.',
  vectors_version: '1.0.0',
  count: vectors.length,
  vectors,
};
writeFileSync(file, JSON.stringify(suite, null, 2) + '\n');
console.log(`wrote trust-receipt.exec.v1.json — ${vectors.length} vectors, ${vectors.filter((vector) => published.has(vector.id)).length} of them unchanged`);
