// SPDX-License-Identifier: Apache-2.0
/**
 * EP-QUORUM-v1 — in-browser (Web Crypto) multi-party approval verifier.
 *
 * The async mirror of packages/verify/quorum.js: it composes the in-browser
 * verifyWebAuthnSignoff (lib/verify-web.js) once per member, then applies the
 * SAME fail-closed quorum predicate. Used by the /try multi-party demo so the
 * quorum verifies entirely client-side, nothing uploaded. Keep this in lockstep
 * with packages/verify/quorum.js — same predicates, same fail-closed semantics.
 *
 * SECURITY BOUNDARY: member keys are carried inside the quorum document. This
 * proves internal cryptographic consistency only. Organizational acceptance
 * additionally requires an out-of-band approver directory and pinned policy.
 */
import { canonicalize, verifyWebAuthnSignoff } from './verify-web.js';

const utf8 = (value) => new TextEncoder().encode(value);

export const SIGNOFF_CHAIN_PROFILE = 'EP-QUORUM-SIGNOFF-CHAIN-v1';

/** Hash the completed proof, not its precomputable challenge context. */
export async function completedSignoffHash(signoff) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256',
    utf8(`${SIGNOFF_CHAIN_PROFILE}\0${canonicalize(signoff)}`)));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** The time text packages/verify/src/instant.ts reads; everything else is NaN. */
export function parseInstant(value) {
  const match = typeof value === 'string'
    && /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:Z|([+-])(\d{2}):(\d{2}))$/.exec(value);
  if (!match) return NaN;
  const [, year, month, day, hour, minute, second, fraction = '', sign, offsetHour = '0', offsetMinute = '0'] = match;
  if (Number(offsetHour) > 23 || Number(offsetMinute) > 59) return NaN;
  const local = new Date(0);
  local.setUTCFullYear(Number(year), Number(month) - 1, Number(day));
  local.setUTCHours(Number(hour), Number(minute), Number(second), Number(fraction.slice(0, 3).padEnd(3, '0')));
  if (local.toISOString().slice(0, 19) !== value.slice(0, 19)) return NaN;
  const offsetMs = (Number(offsetHour) * 60 + Number(offsetMinute)) * 60_000;
  return local.getTime() + (sign === '-' ? offsetMs : -offsetMs);
}

/** An approval says exactly `approved`, or predates typed decisions and carries none. */
function isApprovalContext(context) {
  if (context === null || typeof context !== 'object' || Array.isArray(context)) return false;
  return context.decision === undefined || context.decision === 'approved';
}

/** Either no context carries `field`, or all of them carry one non-empty value. */
function sharedByAllContexts(contexts, field) {
  const values = contexts.map((context) => context?.[field]);
  return values.every((value) => value === undefined)
    || (typeof values[0] === 'string' && values[0].length > 0 && values.every((value) => value === values[0]));
}

async function canonicalKeyFingerprint(spkiB64u) {
  try {
    if (typeof spkiB64u !== 'string' || !spkiB64u) return null;
    const b64 = spkiB64u.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const binary = atob(padded);
    const input = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      'spki', input, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'],
    );
    const canonical = new Uint8Array(await crypto.subtle.exportKey('spki', key));
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', canonical));
    return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return null;
  }
}

export async function verifyQuorum(quorum, opts: Record<string, unknown> = {}) {
  const checks = {
    all_signatures_valid: false,
    action_binding: false,
    decisions_approved: false,
    authorization_instance_shared: false,
    audience_shared: false,
    distinct_humans: false,
    distinct_keys: false,
    initiator_excluded: false,
    roles_admitted: false,
    threshold_met: false,
    order_satisfied: false,
    chain_linked: false,
    within_window: false,
  };
  const members = Array.isArray(quorum?.members) ? quorum.members : null;
  const memberResults: Array<{ approver: string | null; role: string | null; valid: boolean }> = [];
  let reason: string | null = null;

  try {
    const policy = quorum?.policy;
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

    // Hybrid human authorization (policy.required_algorithms) is implemented in
    // packages/verify/quorum.js, which can dispatch to an ML-DSA-65 verifier.
    // This browser twin cannot: no browser ships a WebCrypto ML-DSA, so there
    // is no importKey algorithm to reach it with. Silently IGNORING a stricter
    // pin would be a downgrade, so the twin refuses by name and the caller
    // falls back to the Node verifier.
    if (policy.required_algorithms !== undefined && policy.required_algorithms !== null) {
      return {
        valid: false,
        checks,
        members: memberResults,
        reason: 'required_algorithms_unsupported_in_browser',
      };
    }
    const distinctHumans = policy.distinct_humans !== false;
    const windowSec = Number.isFinite(policy.window_sec) ? policy.window_sec : 900;
    const eligible = Array.isArray(policy.approvers) ? policy.approvers : [];
    const required = Number.isInteger(policy.required) && policy.required > 0 ? policy.required : NaN;
    if (!Number.isInteger(required) || required <= 0 || eligible.length === 0 || required > eligible.length) {
      return { valid: false, checks, members: memberResults };
    }

    let allSigsValid = true;
    let allBound = true;
    const issuedAts: Array<number | null> = [];
    for (const m of members) {
      const r = await verifyWebAuthnSignoff(m?.signoff, m?.approver_public_key, opts);
      memberResults.push({ approver: m?.signoff?.context?.approver ?? null, role: m?.role ?? null, valid: !!r.valid });
      if (!r.valid) allSigsValid = false;
      if (m?.signoff?.context?.action_hash !== actionHash) allBound = false;
      const t = parseInstant(m?.signoff?.context?.issued_at);
      issuedAts.push(Number.isNaN(t) ? null : t);
    }
    checks.all_signatures_valid = allSigsValid;
    checks.action_binding = allBound;

    // Every member an approval, of the same ceremony and for the same relying
    // party wherever one of them names it. Mirrors packages/verify/quorum.js.
    const contexts = members.map((m) => m?.signoff?.context);
    checks.decisions_approved = contexts.every((context) => isApprovalContext(context));
    checks.authorization_instance_shared = sharedByAllContexts(contexts, 'authorization_instance');
    checks.audience_shared = sharedByAllContexts(contexts, 'audience');
    if (!checks.decisions_approved) reason = 'quorum_decision_not_approved';
    else if (!checks.authorization_instance_shared) reason = 'quorum_authorization_instance_mismatch';
    else if (!checks.audience_shared) reason = 'quorum_audience_mismatch';

    const counted = members
      .map((m, i) => ({ m, i, ok: memberResults[i].valid
        && m?.signoff?.context?.action_hash === actionHash
        && isApprovalContext(m?.signoff?.context) }))
      .filter((x) => x.ok);

    const countedApprovers = counted.map((x) => x.m?.signoff?.context?.approver);
    checks.distinct_humans = distinctHumans
      ? new Set(countedApprovers).size === countedApprovers.length
      : true;

    // Distinct device keys: cryptographic floor, unconditional (independent of
    // distinct_humans). One public key in two counted seats is one signer.
    const countedKeys = await Promise.all(counted.map((x) => canonicalKeyFingerprint(x.m?.approver_public_key)));
    checks.distinct_keys = countedKeys.every(Boolean)
      && new Set(countedKeys).size === countedKeys.length;

    // Initiator excluded (SoD): the action's initiator must not also approve it.
    // Require a single agreed initiator across counted members, present, and
    // absent from the counted approver set. Mirrors packages/verify/quorum.js.
    const countedInitiators = counted.map((x) => x.m?.signoff?.context?.initiator);
    const initiator = countedInitiators[0];
    checks.initiator_excluded = counted.length > 0
      && typeof initiator === 'string' && initiator.length > 0
      && countedInitiators.every((v) => v === initiator)
      && !countedApprovers.includes(initiator);

    // A seat is a role and a person. Mirrors rosterSlotKey in packages/verify/quorum.js.
    const seat = (role, approver) => JSON.stringify([role, approver]);
    const eligibleSet = new Set(eligible.map((e) => seat(e.role, e.approver)));
    checks.roles_admitted = counted.length > 0 && counted.every((x) =>
      eligibleSet.has(seat(x.m?.role, x.m?.signoff?.context?.approver)));

    const distinctEligible = new Set(
      counted
        .filter((x) => eligibleSet.has(seat(x.m?.role, x.m?.signoff?.context?.approver)))
        .map((x) => x.m?.signoff?.context?.approver),
    );
    checks.threshold_met = distinctEligible.size >= required;

    if (mode === 'ordered') {
      const seqRolesOk = members.length <= eligible.length && members.every((m, idx) => m?.role === eligible[idx]?.role
        && m?.signoff?.context?.approver === eligible[idx]?.approver);
      const times = issuedAts.slice(0, members.length);
      const timesOk = times.every((t, idx) => t !== null && (idx === 0 || t > (times[idx - 1] as number)));
      checks.order_satisfied = members.length >= required && seqRolesOk && timesOk;
    } else {
      checks.order_satisfied = true;
    }

    if (mode === 'ordered' && policy.ordered_chain === true) {
      const sequence = members;
      let linked = policy.ordered_chain_profile === SIGNOFF_CHAIN_PROFILE
        && sequence.length >= required && sequence.length <= eligible.length;
      for (let index = 0; index < sequence.length; index++) {
        const context = sequence[index]?.signoff?.context ?? {};
        const predecessor = context.prev_signoff_hash;
        if (Object.hasOwn(context, 'prev_context_hash')) linked = false;
        if (index === 0) {
          if (Object.hasOwn(context, 'prev_signoff_hash')) linked = false;
        } else if (predecessor !== await completedSignoffHash(sequence[index - 1]?.signoff)) {
          linked = false;
        }
      }
      checks.chain_linked = linked;
    } else {
      checks.chain_linked = true;
    }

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
    && checks.within_window;
  return reason === null
    ? { valid, checks, members: memberResults }
    : { valid, checks, members: memberResults, reason };
}
