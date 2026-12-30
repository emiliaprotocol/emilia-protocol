// SPDX-License-Identifier: Apache-2.0
/**
 * EP-QUORUM-v1 — multi-party (M-of-N / ordered) approval verification.
 *
 * The "two-person rule," generalized and made offline-verifiable. For the
 * highest-stakes irreversible actions, a single named-human signoff is not
 * enough: policy can require a QUORUM of named humans, each cryptographically
 * binding their own device assertion to the SAME exact action, optionally in a
 * fixed order, all within a time window.
 *
 * This is ADDITIVE over EP-SIGNOFF-v1: it composes the frozen single-signoff
 * verifier (verifyWebAuthnSignoff) once per member and then applies the quorum
 * predicate. The completed-signoff chain is a new versioned composition of
 * existing primitives. Prior symbolic models do not prove that construction;
 * its current evidence is the named regression and cross-language vector set.
 *
 * FAIL-CLOSED by construction: the quorum is `valid: true` only when EVERY
 * predicate holds. Any missing field, parse error, or unmet predicate yields
 * `valid: false`. A partial quorum is a positive "not authorized" signal.
 *
 * EVERY MEMBER IS AN APPROVAL. A device signs whatever its person answered, so a
 * valid signature over a denial is still a denial. The decision is inside the
 * signed context: a member counts only when that context says exactly
 * `approved`, or predates typed decisions and carries none (the rule
 * verifyTrustReceipt applies). One member with any other value makes the whole
 * document invalid. Members that name the ceremony (`authorization_instance`) or
 * the relying party (`audience`) must all name the same one, so approvals given
 * in two rounds, or for two parties, cannot be joined into one quorum.
 *
 * VERIFIED ≠ AUTHORIZED-BY-ORG — the policy is an INPUT, not a trust anchor
 * (mirroring federation.js's verified-vs-accepted discipline). `valid: true`
 * means the members are internally consistent with the `policy` and
 * `approver_public_key`s THIS FUNCTION WAS HANDED — threshold met, distinct
 * humans, roster admitted, window, ordering, signatures. It says NOTHING about
 * whether that policy is the one the organization actually requires. A weaker
 * policy (`required: 1`, a hand-picked roster, a long window) will `valid` just
 * as cleanly as the org's true 2-of-3. Therefore the caller MUST source both
 * inputs OUT OF BAND from trusted material, not from the receipt creator:
 *   - the `policy` from an org-pinned template keyed by (org, action_type)
 *     — see lib/guard-quorum-template.js (evaluateQuorumAgainstTemplate); and
 *   - each `approver_public_key` from server-side enrollment
 *     (approver_credentials), never from the receipt/quorum document.
 * Verifying a creator-declared policy against creator-declared keys proves only
 * internal consistency — it is not authorization.
 *
 * HYBRID HUMAN AUTHORIZATION (policy.required_algorithms, opt-in, absent = OFF)
 * -----------------------------------------------------------------------------
 * WHY IT LOOKS LIKE THIS. A hybrid WebAuthn assertion, one ceremony carrying
 * both a classical and a post-quantum signature, is not something EP can wait
 * for, because nobody is building it. Both live W3C proposals (Microsoft PR
 * 2437, open; the Google explainer merged via PR 2449) specify SINGLE-algorithm
 * PQ credentials and explicitly leave hybrid to the relying party. So hybrid at
 * THIS layer is EP's own design decision, and the only honest construction is
 * the one below: TWO enrolled credentials per approver, one per algorithm, and
 * a quorum policy that requires a signoff from each.
 *
 * WHAT IT MEANS. With `required_algorithms: ['ES256', 'ML-DSA-65']`, every
 * counted approver must appear once per algorithm, each member's signature
 * verified against a key that IS that algorithm. Two mechanically independent
 * signatures over the same action, so a break of either algorithm alone does
 * not forge the approval.
 *
 * FAIL-CLOSED, AND NEVER NARROWED. The required set comes from the policy, not
 * from what the document happened to present: an approver with no enrolled
 * ML-DSA-65 credential does not shrink the requirement to ES256, it fails the
 * quorum with `required_algorithms_satisfied: false` and a named `reason`.
 * Unknown algorithm names, duplicates, and the ordered/ordered_chain modes
 * (whose one-member-per-roster-slot indexing a per-algorithm duplicate would
 * break) all refuse by name rather than verify something weaker.
 *
 * IT IS NOT USABLE IN PRODUCTION TODAY, and says so: no authenticator emits an
 * ML-DSA WebAuthn assertion, so no approver can hold the PQ half yet. The
 * predicate is here, tested against synthetic credentials, so the policy is a
 * configuration change on the day the ecosystem ships rather than a redesign.
 */
import crypto from 'node:crypto';
import {
  verifyWebAuthnSignoff,
  canonicalize,
  webauthnSignatureAlgorithm,
  WEBAUTHN_SIGNATURE_ALGORITHMS,
} from './index.js';

interface QuorumContext {
  approver?: unknown;
  action_hash?: unknown;
  decision?: unknown;
  authorization_instance?: unknown;
  audience?: unknown;
  issued_at?: unknown;
  initiator?: unknown;
  prev_context_hash?: unknown;
  prev_signoff_hash?: unknown;
  [key: string]: unknown;
}
interface QuorumMember {
  role?: unknown;
  approver_public_key?: unknown;
  signoff?: { context?: QuorumContext; [key: string]: unknown } | null;
  [key: string]: unknown;
}
interface QuorumPolicy {
  mode?: unknown;
  required?: unknown;
  approvers?: Array<{ role?: unknown; approver?: unknown }>;
  distinct_humans?: unknown;
  window_sec?: unknown;
  ordered_chain?: unknown;
  ordered_chain_profile?: unknown;
  /**
   * HYBRID HUMAN AUTHORIZATION (opt-in, absent = OFF). See the module header.
   * Each counted approver must produce a valid signoff under EVERY algorithm
   * named here, from a separately enrolled credential.
   */
  required_algorithms?: unknown;
  [key: string]: unknown;
}
interface QuorumDocument {
  policy?: QuorumPolicy | null;
  members?: QuorumMember[];
  action_hash?: unknown;
  [key: string]: unknown;
}
interface MemberResult { approver: unknown; role: unknown; valid: boolean }

export const SIGNOFF_CHAIN_PROFILE = 'EP-QUORUM-SIGNOFF-CHAIN-v1';

/** Commits to the completed native signoff, including its signature bytes.
 * Unlike a precomputable context hash, this establishes a dependency on a
 * prior proof. It does not establish trusted wall-clock time or comprehension.
 */
export function completedSignoffHash(signoff: unknown): string {
  return crypto.createHash('sha256')
    .update(`${SIGNOFF_CHAIN_PROFILE}\0`, 'utf8')
    .update(canonicalize(signoff), 'utf8').digest('hex');
}

/**
 * Whether a signed Authorization Context is an approval: it says exactly
 * `approved`, or it predates typed decisions and carries no decision at all.
 * The caller verifies the signature separately.
 */
export function isApprovalContext(context: unknown): boolean {
  if (context === null || typeof context !== 'object' || Array.isArray(context)) return false;
  const { decision } = context as QuorumContext;
  return decision === undefined || decision === 'approved';
}

/** Either no context carries `field`, or all of them carry one non-empty value. */
function sharedByAllContexts(contexts: unknown[], field: 'authorization_instance' | 'audience'): boolean {
  const values = contexts.map((context) => (context as QuorumContext | null | undefined)?.[field]);
  return values.every((value) => value === undefined)
    || (typeof values[0] === 'string' && values[0].length > 0 && values.every((value) => value === values[0]));
}

function rosterSlotKey(role: unknown, approver: unknown): string {
  return JSON.stringify([role, approver]);
}

/**
 * Parse policy.required_algorithms. Returns the pinned set, `null` when the
 * policy does not engage hybrid at all, or a named refusal reason.
 */
function parseRequiredAlgorithms(
  value: unknown,
): { ok: true; required: string[] | null } | { ok: false; reason: string } {
  if (value === undefined || value === null) return { ok: true, required: null };
  if (!Array.isArray(value) || value.length === 0) {
    return { ok: false, reason: 'required_algorithms_malformed' };
  }
  const seen = new Set<string>();
  for (const alg of value) {
    if (typeof alg !== 'string' || !(WEBAUTHN_SIGNATURE_ALGORITHMS as readonly string[]).includes(alg)) {
      return { ok: false, reason: `required_algorithms_unknown:${String(alg)}` };
    }
    if (seen.has(alg)) return { ok: false, reason: `required_algorithms_duplicate:${alg}` };
    seen.add(alg);
  }
  return { ok: true, required: [...seen] };
}

function spkiFingerprint(value: unknown): string | null {
  try {
    const key = crypto.createPublicKey({
      key: Buffer.from(String(value), 'base64url'),
      format: 'der',
      type: 'spki',
    });
    const der = key.export({ type: 'spki', format: 'der' });
    return crypto.createHash('sha256').update(der).digest('hex');
  } catch {
    return null;
  }
}

/**
 * @param {object} quorum  EP-QUORUM-v1 document:
 *   {
 *     "@type": "ep.quorum",
 *     action_hash: string,                  // the action the whole quorum authorizes
 *     policy: {
 *       mode: "threshold" | "ordered",
 *       required: number,                   // M; ordered mode admits the first M roster slots
 *       approvers: [{ role: string, approver: string }],  // N eligible (role -> named human)
 *       distinct_humans?: boolean,          // default true
 *       window_sec?: number,                // default 900; max span across signatures
 *     },
 *     members: [{ role: string, approver_public_key: string, signoff: {context, webauthn} }],
 *   }
 * @param {object} [opts]  Per-signer options plus expectedPolicy: the complete
 *   out-of-band policy pin. Without a pin, valid means internal consistency,
 *   not that the artifact met the relying party's required approval floor.
 * @returns {{ valid: boolean, checks: object, members: Array<{approver:string|null, role:string|null, valid:boolean}> }}
 */
export function verifyQuorum(quorum: QuorumDocument | null | undefined, opts: Record<string, unknown> = {}) {
  const checks: Record<string, boolean> = {
    all_signatures_valid: false, // every member's device assertion verifies
    action_binding: false,       // every member signed the SAME quorum action_hash
    decisions_approved: false,   // every member's signed decision is an approval
    authorization_instance_shared: false, // members that name a ceremony all name the same one
    audience_shared: false,      // members that name a relying party all name the same one
    distinct_humans: false,      // no human fills two slots (separation of duties)
    distinct_keys: false,        // no single device key fills two slots
    initiator_excluded: false,   // the action's initiator is not one of the approvers (SoD)
    roles_admitted: false,       // each (role, approver) is an eligible policy slot
    threshold_met: false,        // >= required distinct valid approvers
    order_satisfied: false,      // ordered mode: signed in policy sequence, increasing time
    chain_linked: false,         // ordered mode: each signoff cryptographically chains to its predecessor
    within_window: false,        // all signatures within window_sec
    required_algorithms_satisfied: false, // hybrid: every counted approver signed under every required algorithm
  };
  const memberResults: MemberResult[] = [];
  let reason: string | null = null;

  try {
    const policy = quorum?.policy;
    const members = Array.isArray(quorum?.members) ? quorum.members : null;
    const actionHash = quorum?.action_hash;
    if (!policy || !members || members.length === 0 || typeof actionHash !== 'string' || !actionHash) {
      return { valid: false, checks, members: memberResults };
    }

    if (Object.hasOwn(opts, 'expectedPolicy')) {
      const expected = opts.expectedPolicy;
      if (!expected || typeof expected !== 'object' || Array.isArray(expected)
          || canonicalize(expected) !== canonicalize(policy)) {
        return { valid: false, checks, members: memberResults, reason: 'quorum_policy_mismatch' };
      }
    }

    const mode = policy.mode;
    if (mode !== 'ordered' && mode !== 'threshold') {
      return { valid: false, checks, members: memberResults };
    }

    // Hybrid policy, parsed BEFORE anything is verified so a malformed or
    // unknown algorithm pin can never be silently dropped into an ordinary
    // single-algorithm quorum.
    const requiredAlgorithmsParse = parseRequiredAlgorithms(policy.required_algorithms);
    if (!requiredAlgorithmsParse.ok) {
      return { valid: false, checks, members: memberResults, reason: requiredAlgorithmsParse.reason };
    }
    const requiredAlgorithms = requiredAlgorithmsParse.required;
    if (requiredAlgorithms && mode === 'ordered') {
      // Ordered mode pairs members to roster slots by index, and hybrid puts
      // one member per (approver, algorithm). Refuse the combination by name
      // rather than verify an ordering predicate that does not mean what it
      // says under a per-algorithm duplicate.
      return { valid: false, checks, members: memberResults, reason: 'required_algorithms_ordered_unsupported' };
    }

    const distinctHumans = policy.distinct_humans !== false; // default true
    const windowSec = typeof policy.window_sec === 'number' && Number.isFinite(policy.window_sec) ? policy.window_sec : 900;
    const eligible = Array.isArray(policy.approvers) ? policy.approvers : [];
    const required = typeof policy.required === 'number'
      && Number.isInteger(policy.required) && policy.required > 0
      ? policy.required
      : NaN;
    if (!Number.isInteger(required) || required <= 0
        || eligible.length === 0 || required > eligible.length) {
      return { valid: false, checks, members: memberResults };
    }

    // 1. Per-member device-assertion verification (compose the frozen verifier).
    let allSigsValid = true;
    let allBound = true;
    const approverIds: unknown[] = [];
    const issuedAts: Array<number | null> = [];
    for (const m of members) {
      const r = verifyWebAuthnSignoff(m?.signoff as never, String(m?.approver_public_key ?? ''), opts as never);
      const approver = m?.signoff?.context?.approver ?? null;
      const role = m?.role ?? null;
      memberResults.push({ approver, role, valid: !!r.valid });
      if (!r.valid) allSigsValid = false;
      // 2. Action binding: each member must have signed the quorum's action_hash.
      if (m?.signoff?.context?.action_hash !== actionHash) allBound = false;
      approverIds.push(approver);
      const t = Date.parse(typeof m?.signoff?.context?.issued_at === 'string' ? m.signoff.context.issued_at : '');
      issuedAts.push(Number.isNaN(t) ? null : t);
    }
    checks.all_signatures_valid = allSigsValid;
    checks.action_binding = allBound;

    // 2b. What the members signed: every one an approval, and all of the same
    //     ceremony and for the same relying party wherever one of them names it.
    const contexts = members.map((m) => m?.signoff?.context);
    checks.decisions_approved = contexts.every((context) => isApprovalContext(context));
    checks.authorization_instance_shared = sharedByAllContexts(contexts, 'authorization_instance');
    checks.audience_shared = sharedByAllContexts(contexts, 'audience');
    if (!checks.decisions_approved) reason = 'quorum_decision_not_approved';
    else if (!checks.authorization_instance_shared) reason = 'quorum_authorization_instance_mismatch';
    else if (!checks.audience_shared) reason = 'quorum_audience_mismatch';

    // Only members whose assertion verified, is bound AND approves count toward the quorum.
    const counted = members
      .map((m, i) => ({ m, i, ok: memberResults[i].valid
        && m?.signoff?.context?.action_hash === actionHash
        && isApprovalContext(m?.signoff?.context) }))
      .filter((x) => x.ok);

    // The signature algorithm of each counted member, read from the ENROLLED
    // KEY itself, never from a label anywhere in the quorum document.
    const countedAlgorithms = counted.map((x) => webauthnSignatureAlgorithm(x.m?.approver_public_key));

    // 3. Distinct humans (separation of duties).
    const countedApprovers = counted.map((x) => x.m?.signoff?.context?.approver);
    // Under a hybrid policy one approver legitimately fills one seat per
    // required algorithm, so distinctness is over (approver, algorithm). With
    // the policy off this is exactly the previous predicate.
    const distinctnessKeys: unknown[] = requiredAlgorithms
      ? counted.map((_, i) => JSON.stringify([countedApprovers[i] ?? null, countedAlgorithms[i]]))
      : countedApprovers;
    checks.distinct_humans = distinctHumans
      ? new Set(distinctnessKeys).size === distinctnessKeys.length
      : true;

    // 3b. Distinct device keys: no single public key may fill two counted slots.
    //     Defends against one device key enrolled under two approver identities
    //     (which would pass distinct_humans by name while being one signer).
    //     Key-uniqueness is a cryptographic floor, NOT a separation-of-duties
    //     preference: it holds unconditionally, even when distinct_humans is
    //     disabled. One key in two counted seats is one signer, never a quorum.
    const countedKeys = counted.map((x) => spkiFingerprint(x.m?.approver_public_key));
    checks.distinct_keys = countedKeys.every(Boolean)
      && new Set(countedKeys).size === countedKeys.length;

    // 3c. Initiator excluded (separation of duties): the human/agent that
    //     INITIATED the action must never also approve it. Every signed member
    //     context carries context.initiator; require it to be present, to be the
    //     SAME initiator across all counted members, and to differ from every
    //     counted member's own approver identity. Mirrors verifyTrustReceipt's
    //     `initiator && approvers.includes(initiator)` SoD check (index.js).
    const countedInitiators = counted.map((x) => x.m?.signoff?.context?.initiator);
    const initiator = countedInitiators[0];
    checks.initiator_excluded = counted.length > 0
      && typeof initiator === 'string' && initiator.length > 0
      && countedInitiators.every((v) => v === initiator)
      && !countedApprovers.includes(initiator);

    // 4. Roles admitted: each counted member's (role, approver) is an eligible slot.
    const eligibleSet = new Set(eligible.map((e) => rosterSlotKey(e.role, e.approver)));
    checks.roles_admitted = counted.length > 0 && counted.every((x) =>
      eligibleSet.has(rosterSlotKey(x.m?.role, x.m?.signoff?.context?.approver)));

    // 5. Threshold: enough distinct, valid, eligible approvers.
    const distinctEligible = new Set(
      counted
        .filter((x) => eligibleSet.has(rosterSlotKey(x.m?.role, x.m?.signoff?.context?.approver)))
        .map((x) => x.m?.signoff?.context?.approver),
    );
    checks.threshold_met = distinctEligible.size >= required;

    // 5b. Hybrid coverage: every counted approver signed under EVERY algorithm
    //     the POLICY requires. The required set is never narrowed to what was
    //     presented: an approver with no enrolled credential for a required
    //     algorithm fails the quorum with a named reason.
    if (!requiredAlgorithms) {
      checks.required_algorithms_satisfied = true; // policy absent: not applicable
    } else {
      const algorithmsByApprover = new Map<string, Set<string>>();
      counted.forEach((_, i) => {
        const alg = countedAlgorithms[i];
        if (alg === null) return; // a credential of no recognized algorithm covers nothing
        const approverKey = JSON.stringify(countedApprovers[i] ?? null);
        const set = algorithmsByApprover.get(approverKey) ?? new Set<string>();
        set.add(alg);
        algorithmsByApprover.set(approverKey, set);
      });
      const missing: string[] = [];
      for (const [approverKey, algs] of algorithmsByApprover) {
        for (const alg of requiredAlgorithms) {
          if (!algs.has(alg)) missing.push(`${approverKey}:${alg}`);
        }
      }
      const unrecognized = countedAlgorithms.some((alg) => alg === null);
      checks.required_algorithms_satisfied = counted.length > 0
        && algorithmsByApprover.size > 0
        && missing.length === 0
        && !unrecognized;
      if (!checks.required_algorithms_satisfied) {
        reason ??= unrecognized
          ? 'required_algorithms_unrecognized_credential'
          : missing.length > 0
            ? `required_algorithms_missing:${missing.join(',')}`
            : 'required_algorithms_no_counted_members';
      }
    }

    // 6. Order (ordered mode): member roles, in delivery order, match the policy
    //    sequence for every admitted member (at least the first `required`
    //    slots), and signature times strictly increase.
    if (mode === 'ordered') {
      const seqRolesOk = members.length <= eligible.length && members.every((member, idx) => member?.role === eligible[idx]?.role
        && member?.signoff?.context?.approver === eligible[idx]?.approver);
      const times = issuedAts.slice(0, members.length);
      // Array.prototype.every only invokes this callback for `idx` once every
      // prior callback (0..idx-1) returned truthy — so for idx > 0, the
      // `t !== null` check at idx-1 already guaranteed times[idx - 1] is a
      // number. The compiler can't see across that sequential guarantee.
      const timesOk = times.every((t, idx) => {
        const previous = times[idx - 1];
        return t !== null && (idx === 0 || (typeof previous === 'number' && t > previous));
      });
      checks.order_satisfied = members.length >= required && seqRolesOk && timesOk;
    } else {
      checks.order_satisfied = true; // not applicable in threshold mode
    }

    // 6b. Strong ordering requires the versioned completed-signoff profile.
    // Context-only links can all be prepared before anyone signs and cannot
    // establish this dependency. Do not silently accept legacy or mixed links.
    if (mode === 'ordered' && policy.ordered_chain === true) {
      const seq = members;
      let linked = policy.ordered_chain_profile === SIGNOFF_CHAIN_PROFILE
        && seq.length >= required && seq.length <= eligible.length;
      for (let idx = 0; idx < seq.length; idx++) {
        const context = seq[idx]?.signoff?.context ?? {};
        const prev = context.prev_signoff_hash;
        if (Object.hasOwn(context, 'prev_context_hash')) linked = false;
        if (idx === 0) {
          if (Object.hasOwn(context, 'prev_signoff_hash')) linked = false;
        } else if (prev !== completedSignoffHash(seq[idx - 1]?.signoff)) {
          linked = false;
        }
      }
      checks.chain_linked = linked;
    } else {
      checks.chain_linked = true; // not requested / not applicable
    }

    // 7. Window: all counted signatures fall within window_sec of each other.
    const ts = counted.map((x) => issuedAts[x.i]).filter((t) => t !== null);
    checks.within_window = ts.length === counted.length && counted.length > 0
      && (Math.max(...ts) - Math.min(...ts)) <= windowSec * 1000;
  } catch {
    return { valid: false, checks, members: memberResults };
  }

  const valid = checks.all_signatures_valid
    && checks.action_binding
    && checks.decisions_approved
    && checks.authorization_instance_shared
    && checks.audience_shared
    && checks.distinct_humans
    && checks.distinct_keys
    && checks.initiator_excluded
    && checks.roles_admitted
    && checks.threshold_met
    && checks.order_satisfied
    && checks.chain_linked
    && checks.within_window
    && checks.required_algorithms_satisfied;
  // `reason` names a refusal the checks alone do not explain: a pinned policy, the
  // members' decisions, ceremony or audience, or the hybrid predicate.
  return reason === null
    ? { valid, checks, members: memberResults }
    : { valid, checks, members: memberResults, reason };
}
