// SPDX-License-Identifier: Apache-2.0
/**
 * EP-RELIANCE-KERNEL-v1 — runtime enforcement wrapper.
 *
 * The pure verdict lives in @emilia-protocol/verify/reliance (evaluateReliance).
 * This is the deny-by-default RUNTIME point a relying party puts in front of a
 * consequential action: it evaluates the evidence packet against the relying
 * party's pinned EP-RELIANCE-PROFILE-v1, appends the decision to a tamper-evident
 * evidence log, and — on anything other than `rely` — returns a machine-readable
 * refusal (HTTP 428, the same Receipt-Required status the Gate uses) naming the
 * closed verdict and what evidence was required.
 *
 * ALLOW iff verdict === 'rely'. Every other closed verdict, a thrown verifier,
 * or a strict evidence-log failure denies. The kernel never re-derives a verdict
 * of its own — it enforces the one the pure offline verifier computed.
 *
 * ONE-TIME USE. The kernel reads the relying party's consumption state through
 * `isConsumed`; it does not write it. A profile that requires `consumption_proof`
 * makes an allowed check return `consumption_keys`: the receipt, and every
 * approval a human signed for it. The caller reserves all of them in one atomic
 * step before the action, or the same approval can be relied on again.
 */
import { createEvidenceLog } from './evidence.js';
import {
  actionRefusalStatementDigest,
} from './action-refusal-statement.js';
import {
  signRelianceRefusal,
  type RelianceRefusalContext,
  type RelianceRefusalSigner,
} from './reliance-refusal-bridge.js';
import {
  evaluateReliance,
  RELIANCE_PROFILE_VERSION,
  RELIANCE_VERDICTS,
} from '@emilia-protocol/verify/reliance';

type Obj = Record<string, any>;

export interface RelianceRefusalRuntime {
  signer: RelianceRefusalSigner;
  /**
   * Supplies deployment-owned bindings that the verifier cannot safely invent:
   * the compiled program identity, exact CAID/action digest, failed requirement
   * ids, evidence/challenge digests, nonce, and validity window.
   */
  context(args: {
    input: Obj;
    options: Obj;
    profile: Obj | undefined;
    result: Obj;
    decision: Obj;
    challenge: Obj;
  }): Omit<RelianceRefusalContext, 'decision'>
    | Promise<Omit<RelianceRefusalContext, 'decision'>>;
}

const RECEIPT_REQUIRED_STATUS = 428;

export { RELIANCE_VERDICTS, RELIANCE_PROFILE_VERSION };

/** Build the 428 refusal for a non-`rely` verdict. */
function relianceChallenge(verdict, reasons, profile) {
  return {
    status: RECEIPT_REQUIRED_STATUS,
    error: 'do_not_rely',
    verdict,
    reasons: Array.isArray(reasons) ? reasons : [],
    required_assurance: profile?.required_assurance ?? null,
    required_authority: profile?.required_authority === true,
    required_evidence: Array.isArray(profile?.required_evidence) ? profile.required_evidence : [],
    header: { name: 'Reliance-Refused', value: verdict },
  };
}

/**
 * Create a reliance kernel bound to one relying-party profile.
 *
 * @param {object} [cfg]
 * @param {object} [cfg.profile]      the pinned EP-RELIANCE-PROFILE-v1
 * @param {object} [cfg.log]          an evidence log (createEvidenceLog); one is created if absent
 * @param {boolean} [cfg.strictEvidence=true]  fail closed if the evidence log sink fails
 * @returns {{ check: Function, evidence: object }}
 */
export function createRelianceKernel({
  profile,
  log,
  strictEvidence = true,
  refusal,
}: {
  profile?: Obj;
  log?: Obj;
  strictEvidence?: boolean;
  refusal?: RelianceRefusalRuntime;
} = {}) {
  const evidence = log || createEvidenceLog({ strict: strictEvidence });

  if (refusal !== undefined
      && (typeof refusal !== 'object' || typeof refusal.context !== 'function'
        || typeof refusal.signer !== 'object' || refusal.signer === null)) {
    throw new TypeError('reliance refusal runtime requires signer and context');
  }

  /**
   * Evaluate + enforce one evidence packet.
   * @param {object} input  the evaluateReliance input MINUS relying_party_profile (bound here)
   * @param {object} [opts] verifier options { approverKeys, logPublicKey, rpId, revokerKeys, isConsumed }.
   *   `isConsumed(key)` is asked about the receipt ({ receipt_id, action_hash })
   *   and about each signed approval ({ approval_id, action_hash, nonce?,
   *   authorization_instance? }), and must answer `false` to all of them.
   * @returns {Promise<{ allow:boolean, status:number, verdict:string, reasons:string[], checks:object, challenge:(object|null), decision:object, consumption_keys?:object[] }>}
   */
  async function check(input: Obj = {}, opts: Obj = {}) {
    let result: Obj;
    try {
      result = evaluateReliance({ ...input, relying_party_profile: profile }, opts);
    } catch (err) {
      // A thrown verifier is not a maybe — it is a refusal.
      result = { verdict: 'do_not_rely_unsigned', rely: false, reasons: [`verifier_error:${(err as { message?: string })?.message || 'threw'}`], checks: {} };
    }

    const allow = result.verdict === 'rely';
    const actionHash = input?.action?.action_hash ?? input?.receipt?.action_hash ?? null;
    const consumptionKeys = allow && Array.isArray(result.consumption_keys)
      ? { consumption_keys: result.consumption_keys } : {};

    // Deny-by-default: record the decision to the tamper-evident log first. In
    // strict mode a log-sink failure THROWS, which we convert to a refusal — an
    // action whose decision cannot be durably recorded must not proceed.
    let decision;
    try {
      decision = await evidence.record({
        type: 'reliance.decision',
        verdict: result.verdict,
        allow,
        action_hash: actionHash,
        reasons: result.reasons,
        checks: result.checks,
        profile: result.profile ?? null,
        ...consumptionKeys,
      });
    } catch (err) {
      return {
        allow: false,
        status: RECEIPT_REQUIRED_STATUS,
        verdict: 'do_not_rely_unsigned',
        reasons: [`evidence_log_failed:${(err as { message?: string })?.message || 'sink'}`],
        checks: result.checks || {},
        challenge: relianceChallenge('do_not_rely_unsigned', ['evidence_log_failed'], profile),
        decision: null,
      };
    }

    const challenge = allow ? null : relianceChallenge(result.verdict, result.reasons, profile);
    let refusalStatement: Obj | null = null;
    let refusalStatementDigest: string | null = null;
    let refusalStatementError: string | null = null;

    if (!allow && refusal && challenge) {
      try {
        const supplied = await refusal.context({
          input,
          options: opts,
          profile,
          result,
          decision,
          challenge,
        });
        refusalStatement = signRelianceRefusal({
          ...supplied,
          decision: { verdict: result.verdict, reasons: result.reasons, allow: false },
        }, refusal.signer);
        refusalStatementDigest = actionRefusalStatementDigest(refusalStatement);

        // A configured signed-refusal lane is governed evidence, not a response
        // decoration. Record the exact signed digest before exposing the artifact.
        await evidence.record({
          type: 'reliance.refusal_statement',
          verdict: result.verdict,
          action_hash: actionHash,
          refusal_digest: refusalStatementDigest,
          refusal_id: refusalStatement.refusal_id,
          relying_party_id: refusalStatement.relying_party_id,
          program_digest: refusalStatement.program.program_digest,
        });
      } catch (err) {
        refusalStatement = null;
        refusalStatementDigest = null;
        refusalStatementError = `signed_refusal_unavailable:${(err as { message?: string })?.message || 'failed'}`;
      }
    }

    const responseChallenge = challenge === null ? null : {
      ...challenge,
      refusal_statement: refusalStatement,
      refusal_statement_digest: refusalStatementDigest,
      refusal_statement_error: refusalStatementError,
    };

    return {
      allow,
      status: allow ? 200 : RECEIPT_REQUIRED_STATUS,
      verdict: result.verdict,
      reasons: refusalStatementError === null
        ? result.reasons
        : [...result.reasons, refusalStatementError],
      checks: result.checks,
      challenge: responseChallenge,
      decision,
      ...consumptionKeys,
      refusal_statement: refusalStatement,
      refusal_statement_digest: refusalStatementDigest,
      refusal_statement_recorded: refusalStatement !== null,
    };
  }

  return { check, evidence };
}

const relianceKernelApi = { createRelianceKernel };
export default relianceKernelApi;
