// SPDX-License-Identifier: Apache-2.0
// Generator for EP-QUORUM-v1 multi-party (M-of-N / ordered) approval conformance
// vectors. Each member is a REAL WebAuthn ECDSA P-256 assertion (distinct key per
// human) bound to a shared action_hash — so the vectors exercise the real verifier,
// not hand-crafted signatures. Adversarial battery: one negative per quorum
// predicate (threshold, distinct-humans, order, action-binding, window, signature,
// role). Keys and signatures are random. A vector whose id is already in the file
// is therefore kept as it is, byte for byte; delete it from the file to mint it
// anew. Run: node generate-quorum.mjs
import crypto from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const canon = (v) => v === null || v === undefined ? JSON.stringify(v)
  : Array.isArray(v) ? `[${v.map(canon).join(',')}]`
    : typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',')}}`
      : JSON.stringify(v);

// One canonical $40M program-funding release — the action the whole quorum authorizes.
const ACTION = crypto.createHash('sha256')
  .update(canon({ amount: 40_000_000, currency: 'USD', target: 'program/aegis-1' }), 'utf8')
  .digest('hex');

const chainHash = (ctx) => crypto.createHash('sha256').update(canon(ctx), 'utf8').digest('hex');
const CHAIN_PROFILE = 'EP-QUORUM-SIGNOFF-CHAIN-v1';
const signoffHash = (signoff) => crypto.createHash('sha256')
  .update(`${CHAIN_PROFILE}\0`, 'utf8').update(canon(signoff), 'utf8').digest('hex');

// Mint one real member assertion. Bend exactly one thing per negative vector.
// prevContextHash !== null  -> bind this signoff to its predecessor (ordered chain).
// sharedSigner provided      -> reuse a device key across slots (distinct-keys negative).
/**
 * @param {{ role: string, approver: string, issuedAt: string, actionHash?: string,
 *   wrongKey?: boolean, malformSig?: boolean, prevContextHash?: string|null,
 *   sharedSigner?: { publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject }|null,
 *   initiator?: string, crossOrigin?: boolean, signed?: object }} params
 */
function member({
  role,
  approver,
  issuedAt,
  actionHash = ACTION,
  wrongKey = false,
  malformSig = false,
  prevContextHash = null as string | null,
  prevSignoffHash = null as string | null,
  contextOverride = null as any,
  sharedSigner = null as any,
  initiator = 'ent_agent_7',
  crossOrigin = false,
  signed: signedMembers = {},
}: {
  role?: string;
  approver?: string;
  issuedAt?: string;
  actionHash?: string;
  wrongKey?: boolean;
  malformSig?: boolean;
  prevContextHash?: string | null;
  prevSignoffHash?: string | null;
  contextOverride?: any;
  sharedSigner?: any;
  initiator?: string;
  crossOrigin?: boolean;
  /** Further members of the signed context: decision, authorization_instance, audience. */
  signed?: Record<string, string>;
} = {}) {
  const signer = sharedSigner || crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const verifierKey = wrongKey ? crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey : signer.publicKey;
  const context: any = contextOverride || {
    ep_version: '1.0', context_type: 'ep.signoff.v1',
    action_hash: actionHash,
    policy: 'policy_aegis_quorum',
    nonce: 'sig_' + crypto.randomBytes(16).toString('hex'),
    approver, initiator,
    issued_at: issuedAt, expires_at: '2026-06-11T01:00:00.000Z',
    ...signedMembers,
  };
  if (prevContextHash !== null) context.prev_context_hash = prevContextHash;
  if (prevSignoffHash !== null) context.prev_signoff_hash = prevSignoffHash;
  const challenge = crypto.createHash('sha256').update(canon(context), 'utf8').digest().toString('base64url');
  const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin: 'https://www.emiliaprotocol.ai', crossOrigin }), 'utf8');
  const authData = Buffer.concat([
    crypto.createHash('sha256').update('emiliaprotocol.ai', 'utf8').digest(),
    Buffer.from([0x05]), // UP + UV
    Buffer.from([0, 0, 0, 9]),
  ]);
  const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientData).digest()]);
  let signature = crypto.sign('sha256', signed, signer.privateKey).toString('base64url');
  if (malformSig) signature = Buffer.from('not-a-valid-ecdsa-signature').toString('base64url');
  return {
    role,
    approver_public_key: verifierKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    signoff: {
      '@type': 'ep.signoff',
      context,
      webauthn: { authenticator_data: authData.toString('base64url'), client_data_json: clientData.toString('base64url'), signature },
    },
  };
}

// The eligible roster: role -> named human. (Neutral chain-of-command roles.)
const PO = { role: 'program_officer', approver: 'ep:approver:po_rivera' };
const AO = { role: 'authorizing_official', approver: 'ep:approver:ao_chen' };
const IG = { role: 'inspector_general', approver: 'ep:approver:ig_okafor' };
const ROSTER = [PO, AO, IG];
const t = (s) => `2026-06-11T00:0${s}:00.000Z`; // 0..5 minutes

const orderedPolicy = { mode: 'ordered', required: 3, approvers: ROSTER, distinct_humans: true, window_sec: 900 };
// Causal dependency on the completed predecessor proof, not trusted wall-clock.
const orderedChainPolicy = { ...orderedPolicy, ordered_chain: true, ordered_chain_profile: CHAIN_PROFILE };
const thresholdPolicy = { mode: 'threshold', required: 2, approvers: ROSTER, distinct_humans: true, window_sec: 900 };
const orderedTwoOfThreePolicy = { ...orderedChainPolicy, required: 2 };

const V: any[] = [];
const add = (id, description, failure_class, valid, quorum) =>
  V.push({ id, description, failure_class, expect: { valid }, quorum });

// Build an ordered member list where each signoff cryptographically commits, in
// its own signed context, to the hash of its predecessor's completed signoff.
// The hash includes the actual signature, so it cannot be precomputed from
// public challenge contexts. The first member carries no
// predecessor.
function chained(specs) {
  const out: any[] = [];
  let prev: string | null = null;
  for (const s of specs) {
    const m = member({ ...s, prevSignoffHash: prev });
    out.push(m);
    prev = signoffHash(m.signoff);
  }
  return out;
}

// ACCEPT — a genuine ordered 3-party quorum over the exact action.
add('accept_ordered_3of3', 'Ordered quorum (strong chain): Program Officer -> Authorizing Official -> Inspector General, distinct humans, each signoff cryptographically chained to its predecessor, all bound to the action', 'accept', true, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedChainPolicy,
  members: chained([
    { ...PO, issuedAt: t(1) },
    { ...AO, issuedAt: t(2) },
    { ...IG, issuedAt: t(3) },
  ]),
});

// ACCEPT — ordered prefix 2-of-3. `required` is quorum size k in both
// threshold and ordered modes; ordered mode constrains which first k slots may
// satisfy it and proves their order with the predecessor chain.
add('accept_ordered_2of3', 'Ordered prefix quorum: the first 2 of 3 roster slots approve in order with a signed predecessor chain', 'accept', true, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedTwoOfThreePolicy,
  members: chained([
    { ...PO, issuedAt: t(1) },
    { ...AO, issuedAt: t(2) },
  ]),
});

// ACCEPT — threshold 2-of-3 (any two distinct eligible approvers).
add('accept_threshold_2of3', 'Threshold quorum: 2 of 3 eligible approvers sign the exact action', 'accept', true, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: thresholdPolicy,
  members: [member({ ...PO, issuedAt: t(1) }), member({ ...IG, issuedAt: t(2) })],
});

add('reject_unknown_policy_mode', 'An unknown policy mode must not be silently interpreted as threshold', 'structural', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: { ...thresholdPolicy, mode: 'advisory' },
  members: [member({ ...PO, issuedAt: t(1) }), member({ ...IG, issuedAt: t(2) })],
});

// REJECT — a signature made in a cross-origin ceremony is not admitted merely
// because its visible origin string appears in the allowlist.
add('reject_cross_origin_ceremony', 'One quorum member signed in a cross-origin WebAuthn ceremony', 'audience', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: thresholdPolicy,
  members: [member({ ...PO, issuedAt: t(1), crossOrigin: true }), member({ ...IG, issuedAt: t(2) })],
});

// REJECT — under threshold (required 3, only 2 present).
add('reject_under_threshold', 'Only 2 of a required 3 approvers signed', 'threshold', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedPolicy,
  members: chained([{ ...PO, issuedAt: t(1) }, { ...AO, issuedAt: t(2) }]),
});

// REJECT — same human fills two slots (separation of duties).
add('reject_duplicate_human', 'The Program Officer also signs the Inspector General slot — one human, two slots', 'distinct-humans', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedPolicy,
  members: chained([
    { ...PO, issuedAt: t(1) },
    { ...AO, issuedAt: t(2) },
    { role: 'inspector_general', approver: PO.approver, issuedAt: t(3) },
  ]),
});

// REJECT — out of order (ordered mode; AO signs before PO in time).
add('reject_out_of_order', 'Ordered quorum signed out of sequence (times not strictly increasing in role order)', 'order', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedPolicy,
  members: chained([
    { ...PO, issuedAt: t(3) },
    { ...AO, issuedAt: t(2) },
    { ...IG, issuedAt: t(4) },
  ]),
});

// REJECT — one member signed a DIFFERENT action.
add('reject_action_mismatch', 'One approver signed a different action_hash than the quorum authorizes', 'action-binding', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedPolicy,
  members: chained([
    { ...PO, issuedAt: t(1) },
    { ...AO, issuedAt: t(2) },
    { ...IG, issuedAt: t(3), actionHash: 'f'.repeat(64) },
  ]),
});

// REJECT — window exceeded (signatures span > window_sec).
add('reject_expired_window', 'Signatures span longer than the policy window_sec', 'window', false, {
  '@type': 'ep.quorum', action_hash: ACTION,
  policy: { ...orderedPolicy, window_sec: 60 },
  members: chained([
    { ...PO, issuedAt: t(1) },
    { ...AO, issuedAt: t(2) },
    { ...IG, issuedAt: t(5) }, // 4 min span > 60s
  ]),
});

// REJECT — one bad signature (wrong key).
add('reject_one_bad_signature', 'One member assertion verifies against the wrong key', 'cryptographic', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedPolicy,
  members: chained([
    { ...PO, issuedAt: t(1) },
    { ...AO, issuedAt: t(2), wrongKey: true },
    { ...IG, issuedAt: t(3) },
  ]),
});

// REJECT — ineligible role/approver (not on the roster).
add('reject_wrong_role', 'A signer whose (role, approver) is not an eligible quorum slot', 'role', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: thresholdPolicy,
  members: [
    member({ ...PO, issuedAt: t(1) }),
    member({ role: 'intern', approver: 'ep:approver:not_on_roster', issuedAt: t(2) }),
  ],
});

// REJECT — broken ordering chain. Every signature is valid, the order and times
// are correct, but the final signoff commits (inside its signed context) to the
// WRONG predecessor hash — so the cryptographic order chain does not link.
const bc0 = member({ ...PO, issuedAt: t(1) });
const bc1 = member({ ...AO, issuedAt: t(2), prevSignoffHash: signoffHash(bc0.signoff) });
const bc2 = member({ ...IG, issuedAt: t(3), prevSignoffHash: '0'.repeat(64) }); // not the hash of bc1
add('reject_broken_chain', 'Strong-chain ordered quorum where the final signoff commits to the wrong predecessor hash — chain_linked fails though every signature is valid', 'chain', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: orderedChainPolicy,
  members: [bc0, bc1, bc2],
});

// REJECT — two distinct approver identities backed by the SAME device key.
// distinct_humans passes by name, but one key cannot fill two slots.
const dupKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
add('reject_duplicate_key', 'Two distinct approver identities sign with the same device key — distinct_keys fails', 'distinct-keys', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: thresholdPolicy,
  members: [
    member({ ...PO, issuedAt: t(1), sharedSigner: dupKey }),
    member({ ...IG, issuedAt: t(2), sharedSigner: dupKey }),
  ],
});

// REJECT — the action's INITIATOR is also a counted approver (separation of
// duties). The PO's own identity is reused as the initiator in every signed
// context, so a member who INITIATED the action also approves it. Every other
// predicate passes (valid signatures, distinct humans, distinct keys, eligible
// roles, threshold met, window); the ONLY failing check is initiator_excluded.
// The eligible roster INCLUDES the PO so roles_admitted is not the failing check.
const initiatorId = PO.approver;
add('reject_initiator_is_approver', 'The action initiator is also a counted approver — one party both initiates and approves (SoD violation)', 'initiator-excluded', false, {
  '@type': 'ep.quorum', action_hash: ACTION,
  policy: { mode: 'threshold', required: 2, approvers: ROSTER, distinct_humans: true, window_sec: 900 },
  members: [
    member({ ...PO, issuedAt: t(1), initiator: initiatorId }),
    member({ ...AO, issuedAt: t(2), initiator: initiatorId }),
  ],
});

// REJECT — distinct_humans DISABLED, yet a single device key fills two seats.
// distinct_humans:false switches OFF the by-name separation, but key-uniqueness
// is a cryptographic floor that holds UNCONDITIONALLY: one key in two counted
// seats is one signer, never a quorum. The initiator (ent_agent_7, the default)
// differs from both approvers so initiator_excluded passes; the ONLY failing
// check is distinct_keys.
const sharedNoDistinct = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
add('reject_distinct_humans_false_shared_key', 'distinct_humans:false with one device key across two seats — distinct_keys is unconditional and must still reject', 'distinct-keys', false, {
  '@type': 'ep.quorum', action_hash: ACTION,
  policy: { mode: 'threshold', required: 2, approvers: ROSTER, distinct_humans: false, window_sec: 900 },
  members: [
    member({ ...PO, issuedAt: t(1), sharedSigner: sharedNoDistinct }),
    member({ ...IG, issuedAt: t(2), sharedSigner: sharedNoDistinct }),
  ],
});

// Preserve the key-encoding and algorithm-floor regressions in the generator.
const noncanonical = structuredClone(V.find((v) => v.id === 'reject_duplicate_key').quorum);
noncanonical.members[1].approver_public_key += '=';
add('reject_noncanonical_spki_second_seat', 'One key fills two seats under a padded base64url SPKI spelling; canonical decoding must refuse', 'non-canonical-key-encoding', false, noncanonical);
for (const [suffix, algorithms] of [['malformed', []], ['unknown', ['RS256']]]) {
  const q = structuredClone(V.find((v) => v.id === 'accept_threshold_2of3').quorum);
  q.policy.required_algorithms = algorithms;
  add(`reject_required_algorithms_${suffix}`, 'A malformed or unknown algorithm requirement is never silently ignored', 'required-algorithms', false, q);
}

// All contexts are precomputed, then real signatures are made IG -> AO -> PO.
// Presentation is PO -> AO -> IG. Legacy context hashes cannot prove causality.
const reverseContexts: any[] = [];
for (let i = 0; i < ROSTER.length; i++) {
  const context: any = {
    ep_version: '1.0', context_type: 'ep.signoff.v1', action_hash: ACTION,
    policy: 'policy_aegis_quorum', nonce: `reverse_${i}`,
    approver: ROSTER[i].approver, initiator: 'ent_agent_7',
    issued_at: t(i + 1), expires_at: '2026-06-11T01:00:00.000Z',
  };
  if (i > 0) context.prev_context_hash = chainHash(reverseContexts[i - 1]);
  reverseContexts.push(context);
}
const reverseMembers: any[] = [];
for (let i = ROSTER.length - 1; i >= 0; i--) {
  reverseMembers[i] = member({ ...ROSTER[i], contextOverride: reverseContexts[i] });
}
for (const withProfile of [false, true]) {
  add(`reject_reverse_context_chain_${withProfile ? 'profile' : 'legacy'}`,
    'Real signatures made in reverse order over precomputable context links must not satisfy a causal-chain policy',
    'chain', false, { '@type': 'ep.quorum', action_hash: ACTION,
      policy: withProfile ? orderedChainPolicy : { ...orderedPolicy, ordered_chain: true }, members: reverseMembers });
}
for (const [suffix, profile] of [['missing', undefined], ['unknown', 'EP-QUORUM-SIGNOFF-CHAIN-v999']]) {
  const q = structuredClone(V[0].quorum);
  if (profile === undefined) delete q.policy.ordered_chain_profile;
  else q.policy.ordered_chain_profile = profile;
  add(`reject_chain_profile_${suffix}`, 'Strong-chain profile must be present and recognized', 'chain', false, q);
}
const mixedFirst = member({ ...PO, issuedAt: t(1), contextOverride: {
  ...reverseContexts[0], prev_signoff_hash: null,
} });
const mixed = [mixedFirst, member({ ...AO, issuedAt: t(2), prevSignoffHash: signoffHash(mixedFirst.signoff) })];
add('reject_first_predecessor_null', 'The first member must omit the predecessor field, not supply null', 'chain', false,
  { '@type': 'ep.quorum', action_hash: ACTION, policy: orderedTwoOfThreePolicy, members: mixed });

// ── One predicate per vector ────────────────────────────────────────────────
// Most vectors above break the threshold as well, because a member that fails is
// not counted. In each vector below exactly ONE check fails, so a verifier that
// lost it accepts the vector: a threshold quorum one approval short, and complete
// quorums with a third member, or a policy, that has to spoil them all the same.
add('reject_threshold_2of3_with_one_approval', 'Threshold quorum: 2 of 3 eligible approvers are required and only one signed', 'threshold', false, {
  '@type': 'ep.quorum', action_hash: ACTION, policy: thresholdPolicy,
  members: [member({ ...PO, issuedAt: t(1) })],
});
const besideCompleteQuorum = (third: Record<string, unknown>) => ({
  '@type': 'ep.quorum', action_hash: ACTION, policy: thresholdPolicy,
  members: [member({ ...PO, issuedAt: t(1) }), member({ ...IG, issuedAt: t(2) }), member({ issuedAt: t(3), ...third })],
});
add('reject_outsider_beside_complete_quorum', 'Two eligible approvers complete the 2-of-3 quorum, and somebody who is not on the roster signed as a third member', 'role', false,
  besideCompleteQuorum({ role: 'intern', approver: 'ep:approver:not_on_roster' }));
add('reject_one_human_twice_beside_complete_quorum', 'Two eligible approvers complete the 2-of-3 quorum, and one of them signed a second time with another key', 'distinct-humans', false,
  besideCompleteQuorum(PO));
add('reject_other_action_beside_complete_quorum', 'Two eligible approvers complete the 2-of-3 quorum, and the third signed another action', 'action-binding', false,
  besideCompleteQuorum({ ...AO, actionHash: 'f'.repeat(64) }));
add('reject_bad_signature_beside_complete_quorum', 'Two eligible approvers complete the 2-of-3 quorum, and the signature of the third is not genuine', 'cryptographic', false,
  besideCompleteQuorum({ ...AO, wrongKey: true }));
{
  const q = structuredClone(V.find((v) => v.id === 'accept_threshold_2of3').quorum);
  q.policy.required_algorithms = ['ES256', 'ML-DSA-65'];
  add('reject_required_algorithm_missing', 'The policy requires every approver to sign with ES256 and with ML-DSA-65. Both signed with ES256 only', 'required-algorithms', false, q);
}

// What the members signed. Every signature below is genuine, every person is
// distinct and eligible, and the threshold of approvals is met wherever it can be:
// only the signed text decides.
const APPROVED = { decision: 'approved' };
const answers = (...signed: Array<Record<string, string>>) => ({
  '@type': 'ep.quorum', action_hash: ACTION, policy: thresholdPolicy,
  members: signed.map((members, i) => member({ ...ROSTER[i], issuedAt: t(i + 1), signed: members })),
});
const CEREMONY = { ...APPROVED, authorization_instance: 'instance-1', audience: 'https://treasury.example' };

add('accept_signed_approvals', 'Threshold quorum whose signed contexts all say decision approved', 'accept', true, answers(APPROVED, APPROVED));
add('accept_shared_instance_and_audience', 'Threshold quorum whose signed contexts all name the same authorization_instance and the same audience', 'accept', true, answers(CEREMONY, CEREMONY));
add('reject_quorum_of_denials', 'Two eligible people signed a denial; two genuine signatures are not two approvals', 'decision', false, answers({ decision: 'denied' }, { decision: 'denied' }));
add('reject_denial_beside_enough_approvals', 'A signed denial stands beside enough approvals; one member that did not approve invalidates the whole document', 'decision', false, answers(APPROVED, APPROVED, { decision: 'denied' }));
add('reject_rejected_decision', 'One member signed decision rejected beside enough approvals', 'decision', false, answers(APPROVED, APPROVED, { decision: 'rejected' }));
add('reject_unknown_decision', 'One member signed a decision value no profile defines; it is refused, not read as an approval', 'decision', false, answers(APPROVED, APPROVED, { decision: 'acknowledged' }));
add('reject_mixed_authorization_instances', 'Two approvals of the same action from two different ceremonies are joined into one quorum', 'authorization-instance', false, answers(CEREMONY, { ...CEREMONY, authorization_instance: 'instance-2' }));
add('reject_partial_authorization_instance', 'One approval names its ceremony and the other names none, so nothing says they belong together', 'authorization-instance', false, answers({ ...APPROVED, authorization_instance: 'instance-1' }, APPROVED));
add('reject_mixed_audiences', 'Two approvals of the same action given for two different relying parties are joined into one quorum', 'audience', false, answers(CEREMONY, { ...CEREMONY, audience: 'https://other.example' }));

const file = new URL('./quorum.v1.json', import.meta.url);
const published = new Map<string, any>((existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')).vectors : []).map((vector: any) => [vector.id, vector]));
const vectors = V.map((vector) => published.get(vector.id) ?? vector);

const suite = {
  suite: 'EP-QUORUM-v1',
  profile: 'Multi-party (M-of-N / ordered) human approval over EP-SIGNOFF-v1 members',
  vectors_version: '1.2.0',
  description: 'Adversarial quorum vectors with real WebAuthn assertions. The EP-QUORUM-SIGNOFF-CHAIN-v1 profile binds each successor context to the domain-separated hash of its completed predecessor signoff, including signature bytes. Legacy context-only links cannot satisfy this profile. This establishes causal proof dependence, not trusted wall-clock time or human comprehension. Every member must be an approval: a signed decision other than approved, or a second authorization_instance or audience, invalidates the whole document. A conformant verifier MUST return expect.valid for every vector.',
  count: vectors.length,
  vectors,
};
writeFileSync(file, JSON.stringify(suite, null, 2) + '\n');
console.log(`wrote quorum.v1.json — ${vectors.length} vectors, ${vectors.filter((vector) => published.has(vector.id)).length} of them unchanged`);
