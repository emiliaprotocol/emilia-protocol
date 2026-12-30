// SPDX-License-Identifier: Apache-2.0
/**
 * EP multi-party signoff orchestration — the "trail of signatories" engine.
 *
 * Pure, stateless logic over the attestations collected for a quorum-gated
 * action. Two responsibilities:
 *
 *   canAccept()  — incremental, server-side enforcement: when a new approver
 *                  attests, decide whether to ACCEPT it into the trail. Rejects
 *                  a wrong action, a signed decision that is not an approval,
 *                  another ceremony or audience than the trail names, an
 *                  ineligible role, a duplicate human, an out-of-order signer
 *                  (ordered mode), a stale signature (outside the window), or a
 *                  bad signature — *at attest time*, so a bad signer never
 *                  enters the trail.
 *   quorumGate() — is the accumulated trail a SATISFIED quorum? Composes the
 *                  frozen, cross-language-verified verifyQuorum (the same
 *                  fail-closed predicate JS/Python/Go agree on). An action may
 *                  only consume the signoff once this returns satisfied:true.
 *
 * This is the deployment-agnostic core. The fielded flow (persist the quorum
 * policy on a challenge; store each accepted attestation; gate consume on
 * quorumGate) wires DB + API routes to these functions — that layer is the
 * next increment; this module is what it enforces with.
 */
import { canonicalize, verifyQuorum, verifyWebAuthnSignoff } from '../../packages/verify/index.js';
import { parseInstant } from '../../packages/verify/instant.js';
import { completedSignoffHash, isApprovalContext, SIGNOFF_CHAIN_PROFILE } from '../../packages/verify/quorum.js';

const ctxOf = (m) => m?.signoff?.context ?? {};
const slotKey = (role, approver) => `${role} ${approver}`;

/**
 * Should an incoming attestation be admitted into the trail?
 * @returns {{ ok: boolean, reason?: string }}
 */
export function canAccept(policy, actionHash, existing, incoming, opts: Record<string, unknown> = {}) {
  if (!policy || typeof actionHash !== 'string' || !actionHash) return { ok: false, reason: 'no_policy' };
  const eligible = Array.isArray(policy.approvers) ? policy.approvers : [];
  if (eligible.length === 0) return { ok: false, reason: 'no_eligible_approvers' };
  const distinctHumans = policy.distinct_humans !== false;
  const windowSec = Number.isFinite(policy.window_sec) ? policy.window_sec : 900;
  const ordered = policy.mode === 'ordered';
  const cx = ctxOf(incoming);

  if (Object.hasOwn(opts, 'expectedPolicy') && canonicalize(opts.expectedPolicy) !== canonicalize(policy)) {
    return { ok: false, reason: 'quorum_policy_mismatch' };
  }
  if (policy.ordered_chain === true) {
    if (!ordered || policy.ordered_chain_profile !== SIGNOFF_CHAIN_PROFILE) {
      return { ok: false, reason: 'unsupported_chain_profile' };
    }
    if (Object.hasOwn(cx, 'prev_context_hash')
        || (existing.length === 0 ? Object.hasOwn(cx, 'prev_signoff_hash')
          : cx.prev_signoff_hash !== completedSignoffHash(existing[existing.length - 1]?.signoff))) {
      return { ok: false, reason: 'broken_chain' };
    }
  }

  // 1. Action binding — must be signing the exact action this quorum authorizes.
  if (cx.action_hash !== actionHash) return { ok: false, reason: 'action_mismatch' };

  // 1b. Approval — one member that did not approve makes verifyQuorum refuse the
  //     whole trail, and so does a second ceremony or a second audience.
  if (!isApprovalContext(cx)) return { ok: false, reason: 'decision_not_approved' };
  for (const field of ['authorization_instance', 'audience']) {
    if (existing.some((m) => ctxOf(m)[field] !== cx[field])) return { ok: false, reason: `${field}_mismatch` };
  }

  // 2. Role eligibility — (role, approver) must be a slot on the roster.
  const eligibleSet = new Set(eligible.map((e) => slotKey(e.role, e.approver)));
  if (!eligibleSet.has(slotKey(incoming?.role, cx.approver))) return { ok: false, reason: 'ineligible_role' };

  // 3. Separation of duties — no human fills two slots.
  if (distinctHumans && existing.some((m) => ctxOf(m).approver === cx.approver)) {
    return { ok: false, reason: 'duplicate_human' };
  }

  // 4. Order — in ordered mode the next signer must be the next roster slot.
  if (ordered) {
    const expected = eligible[existing.length];
    if (!expected || incoming?.role !== expected.role || cx.approver !== expected.approver) {
      return { ok: false, reason: 'out_of_order' };
    }
  }

  // 5. Window — within window_sec of the first accepted signature.
  if (existing.length > 0) {
    const t0 = parseInstant(ctxOf(existing[0]).issued_at);
    const ti = parseInstant(cx.issued_at);
    if (Number.isNaN(t0) || Number.isNaN(ti) || Math.abs(ti - t0) > windowSec * 1000) {
      return { ok: false, reason: 'window_exceeded' };
    }
    if (ordered && !(ti > parseInstant(ctxOf(existing[existing.length - 1]).issued_at))) {
      return { ok: false, reason: 'non_increasing_time' };
    }
  }

  // 6. Signature — the device assertion must actually verify.
  if (!verifyWebAuthnSignoff(incoming?.signoff, incoming?.approver_public_key, opts).valid) {
    return { ok: false, reason: 'invalid_signature' };
  }

  return { ok: true };
}

/**
 * Is the accumulated trail a satisfied quorum? Composes verifyQuorum (the
 * frozen, tri-language-verified predicate). An action may consume only when
 * satisfied === true.
 * @returns {{ satisfied: boolean, checks: object, members: Array }}
 */
export function quorumGate(policy, actionHash, members, opts = {}) {
  const r = verifyQuorum({ '@type': 'ep.quorum', action_hash: actionHash, policy, members },
    { expectedPolicy: policy, ...opts });
  return { satisfied: r.valid, checks: r.checks, members: r.members };
}

/**
 * Convenience: fold a stream of candidate attestations through canAccept, then
 * gate. Returns the accepted trail, any rejections (with reasons), and whether
 * the quorum is satisfied. Pure — does no I/O.
 */
export function evaluateTrail(policy, actionHash, candidates, opts = {}) {
  const accepted: Record<string, any>[] = [];
  const rejected: { approver: any; role: any; reason: string | undefined }[] = [];
  for (const c of candidates || []) {
    const r = canAccept(policy, actionHash, accepted, c, opts);
    if (r.ok) accepted.push(c);
    else rejected.push({ approver: ctxOf(c).approver ?? null, role: c?.role ?? null, reason: r.reason });
  }
  const gate = quorumGate(policy, actionHash, accepted, opts);
  return { accepted, rejected, ...gate };
}
