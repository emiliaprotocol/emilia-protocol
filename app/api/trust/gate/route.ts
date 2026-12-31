// SPDX-License-Identifier: Apache-2.0
// EMILIA Protocol — POST /api/trust/gate
// Trust gate: pre-action check. Returns allow/review/deny before executing a high-stakes action.

import { NextResponse, type NextRequest } from 'next/server';
import { randomUUID } from 'node:crypto';
import { verifyDelegation } from '@/lib/delegation';
import { delegationLimitRefusal } from '@/lib/delegation-limit';
import { canonicalEvaluate } from '@/lib/canonical-evaluator';
import { EP_ERRORS, TrustEvaluationError } from '@/lib/errors';
import { buildTrustDecision } from '@/lib/trust-decision';
import { authenticateRequest } from '@/lib/supabase';
import { authEntityId, authEntityActor } from '@/lib/auth-projections.js';
import { getGuardedClient } from '@/lib/write-guard';
import { protocolWrite, COMMAND_TYPES } from '@/lib/protocol-write';
import { canonicalize } from '@/lib/canonical-json';
import { sha256 } from '@/lib/handshake/invariants';
import { authorizeHandshakeVerify } from '@/lib/handshake-auth';
import { consumeHandshake, isHandshakeConsumed } from '@/lib/handshake/consume';
import { readLimitedJson } from '@/lib/http/body-limit';
import {
  buildGateCommitBindingFromGateRequest,
  GATE_COMMIT_BINDING_VERSION,
  GateCommitBindingError,
  hashGateCommitBinding,
} from '@/lib/gate-commit-binding';
import { logger } from '../../../../lib/logger.js';

const MAX_TRUST_GATE_BYTES = 256 * 1024;

const GATE_POLICIES = {
  strict:     { min_ee: 40,  max_dispute_rate: 0.02, require_established: true },
  standard:   { min_ee: 15,  max_dispute_rate: 0.05, require_established: false },
  permissive: { min_ee: 5,   max_dispute_rate: 0.15, require_established: false },
};

/** Whether the handshake checked this entity as its other side. */
async function isHandshakeResponder(
  client: ReturnType<typeof getGuardedClient>,
  handshakeId: string,
  entityId: string,
): Promise<boolean> {
  const { data, error } = await client
    .from('handshake_parties')
    .select('id')
    .eq('handshake_id', handshakeId)
    .eq('party_role', 'responder')
    .eq('entity_ref', entityId)
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(`Failed to read the handshake parties: ${error.message}`);
  return data !== null;
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  try {
    // Authentication does not depend on the request body. Reject anonymous
    // callers before spending parser/canonicalizer work on attacker-controlled
    // input. Routes whose auth policy depends on a body field are a separate
    // case; this route has no such dependency.
    const auth = await authenticateRequest(request);
    if (auth.status === 503) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (auth.error) return EP_ERRORS.UNAUTHORIZED();

    // readLimitedJson's parameter/return types aren't native TS annotations
    // yet (its options param's inferred type is currently narrower than its
    // documented `{ emptyValue?, invalidValue? }` contract); call through
    // `any` and cast the result to the documented ok/error union.
    const parsed = (await (readLimitedJson as any)(request, MAX_TRUST_GATE_BYTES, { invalidValue: {} })) as
      | { ok: true; value: any }
      | { ok: false; status: number; code: string; detail: string };
    if (!parsed.ok) {
      return NextResponse.json({ error: parsed.detail || 'Request body too large', code: parsed.code }, { status: parsed.status });
    }
    const body = parsed.value ?? {};

    const actor = authEntityActor(auth);
    const callerEntityId = authEntityId(auth);
    const handshakeActor = { entity_id: callerEntityId };

    const { entity_id, action, policy = 'standard', value_usd, delegation_id, handshake_id, resource_ref, intent_ref } = body;

    if (!entity_id || !action) {
      return EP_ERRORS.BAD_REQUEST('entity_id and action are required');
    }
    if (entity_id !== callerEntityId && !delegation_id) {
      return NextResponse.json({
        error: 'entity_id must match the authenticated entity unless a delegation is supplied',
        code: 'cross_entity_authorization_required',
      }, { status: 403 });
    }

    let gateBindingHash: string;
    try {
      gateBindingHash = hashGateCommitBinding(buildGateCommitBindingFromGateRequest(body));
    } catch (error) {
      if (error instanceof GateCommitBindingError) {
        return EP_ERRORS.BAD_REQUEST(error.message);
      }
      throw error;
    }

    // Fetch entity trust data via canonical evaluator
    const result = await canonicalEvaluate(entity_id, {
      includeDisputes: true,
      includeEstablishment: true,
    });

    if (result.error) {
      return NextResponse.json(buildTrustDecision({
        decision: 'deny',
        entityId: entity_id,
        policyUsed: policy,
        confidence: 'unknown',
        reasons: ['Entity not found in EP registry'],
        warnings: [],
        appealPath: 'https://emiliaprotocol.ai/appeal',
        extensions: {
          action,
        },
      }));
    }

    const policyConfig = GATE_POLICIES[policy] || GATE_POLICIES.standard;
    const reasons: string[] = [];
    const warnings: string[] = [];
    const ee = result.effectiveEvidence || 0;
    const conf = result.confidence || 'pending';
    const disputeRate = result.profile?.behavioral?.dispute_rate ?? 0;

    // Evaluate gate conditions
    if (ee < policyConfig.min_ee) {
      reasons.push(`Insufficient evidence: ${ee.toFixed(1)} (required: ${policyConfig.min_ee})`);
    }

    if (policyConfig.require_established && !result.establishment?.established) {
      reasons.push('Entity has not established long-term trust history');
    }

    if (disputeRate / 100 > policyConfig.max_dispute_rate) {
      reasons.push(`Dispute rate ${disputeRate}% exceeds policy max ${policyConfig.max_dispute_rate * 100}%`);
    }

    // Scale policy strictness with transaction value
    if (value_usd && value_usd > 10000 && policy !== 'strict') {
      if (ee < GATE_POLICIES.strict.min_ee) {
        reasons.push(`High-value transaction ($${value_usd}) requires strict policy threshold`);
      }
    }

    // Verify delegation if provided
    let delegationVerified: boolean | null = null;
    if (delegation_id) {
      try {
        const dlg = await verifyDelegation(delegation_id, action);
        // A valid action scope alone is not enough. The authenticated caller
        // must be the delegated agent and the requested entity must be the
        // delegation principal; otherwise a caller can mint a commit for an
        // unrelated entity by presenting any in-scope delegation id.
        const delegationBindingMatches = dlg.agent_entity_id === callerEntityId
          && dlg.principal_id === entity_id;
        const overLimit = delegationLimitRefusal(dlg, value_usd);
        delegationVerified = dlg.valid
          && (dlg.action_permitted !== false)
          && delegationBindingMatches
          && !overLimit;
        if (!delegationVerified) {
          reasons.push(!delegationBindingMatches
            ? 'Delegation principal/agent does not match the authenticated request'
            : (dlg.reason || overLimit || 'Delegation is invalid or action not in scope'));
        }
      } catch {
        delegationVerified = false;
        reasons.push('Could not verify delegation');
      }
    }

    // Verify handshake if provided. The caller must be an initiator, responder,
    // or policy-designated verifier; knowing a handshake UUID is not authority.
    let handshakeVerified: boolean | null = null;
    let handshakeBinding: any = null;
    if (body.handshake_id) {
      try {
        const hsReadClient = getGuardedClient();
        await authorizeHandshakeVerify(hsReadClient, authEntityId(auth), body.handshake_id);

        const { data: hs, error: hsError } = await hsReadClient
          .from('handshakes')
          .select('handshake_id, status, action_type, resource_ref, action_hash, policy_hash')
          .eq('handshake_id', body.handshake_id)
          .maybeSingle();

        if (hsError) {
          reasons.push('Could not verify handshake');
          handshakeVerified = false;
        } else if (!hs) {
          reasons.push('Handshake not found');
          handshakeVerified = false;
        } else if (hs.status !== 'verified') {
          reasons.push(`Handshake status is '${hs.status}', expected 'verified'`);
          handshakeVerified = false;
        } else {
          // Verify action binding matches
          if (hs.action_type && hs.action_type !== action) {
            reasons.push(`Handshake action_type '${hs.action_type}' does not match requested action '${action}'`);
            handshakeVerified = false;
          } else if (body.resource_ref && hs.resource_ref && hs.resource_ref !== body.resource_ref) {
            reasons.push(`Handshake resource_ref mismatch`);
            handshakeVerified = false;
          } else if (hs.action_hash) {
            // Verify action_hash: re-compute from current request and compare with initiation snapshot
            const actionIntent = { action_type: action || null, resource_ref: body.resource_ref || null, intent_ref: body.intent_ref || null };
            const currentActionHash = sha256(canonicalize(actionIntent));
            if (currentActionHash !== hs.action_hash) {
              reasons.push('Handshake action_hash mismatch — action intent tampered');
              handshakeVerified = false;
            }
          }

          if (handshakeVerified !== false) {
            // Verification sets consumed_at on every binding it accepts. That
            // says the handshake was accepted, not that it was used. Its use is
            // the one row it can have in handshake_consumptions.
            const { data: binding, error: bindingError } = await hsReadClient
              .from('handshake_bindings')
              .select('binding_hash, expires_at, initiator_entity_ref')
              .eq('handshake_id', body.handshake_id)
              .maybeSingle();

            const expiryMs = Date.parse(binding?.expires_at || '');
            if (bindingError) {
              reasons.push('Could not verify handshake binding');
              handshakeVerified = false;
            } else if (!binding?.binding_hash) {
              reasons.push('Handshake binding not found');
              handshakeVerified = false;
            } else if (binding.initiator_entity_ref !== entity_id) {
              // The handshake covers its initiator's action. The other side is
              // a party to it too, but must not spend it on an action of its own.
              reasons.push('Handshake was initiated by another entity');
              handshakeVerified = false;
            } else if (body.counterparty_entity_id
                && !(await isHandshakeResponder(hsReadClient, body.handshake_id, body.counterparty_entity_id))) {
              reasons.push('Handshake does not include the counterparty');
              handshakeVerified = false;
            } else if (await isHandshakeConsumed(body.handshake_id)) {
              reasons.push('Handshake binding already consumed');
              handshakeVerified = false;
            } else if (!Number.isFinite(expiryMs) || expiryMs <= Date.now()) {
              reasons.push('Handshake binding expired');
              handshakeVerified = false;
            } else {
              handshakeBinding = binding;
              handshakeVerified = true;
            }
          }
        }
      } catch {
        handshakeVerified = false;
        reasons.push('Could not verify handshake');
      }
    }

    let decision: 'allow' | 'review' | 'deny' = reasons.length === 0 ? 'allow' : 'deny';

    // A gate decision is usable only when backed by a durable allow commit.
    // For a handshake-backed decision, atomically consume the handshake first.
    // This deliberately burns the approval if later commit issuance is uncertain:
    // availability loss is safer than executing the same approval twice.
    let commit_ref: any = null;
    if (decision === 'allow') {
      try {
        if (body.handshake_id) {
          await consumeHandshake({
            handshake_id: body.handshake_id,
            binding_hash: handshakeBinding.binding_hash,
            consumed_by_type: 'trust_gate',
            consumed_by_id: randomUUID(),
            actor: handshakeActor,
            consumed_by_action: action,
          });
        }

        const commitResult = await protocolWrite({
          type: COMMAND_TYPES.ISSUE_COMMIT,
          actor,
          input: {
            entity_id,
            action_type: action,
            ...(delegation_id ? { delegation_id } : {}),
            // Issuance checks the value against the delegation's limit again.
            ...(delegation_id && value_usd != null ? { max_value_usd: value_usd } : {}),
            scope: {
              policy,
              gate_binding_version: GATE_COMMIT_BINDING_VERSION,
              gate_binding_hash: gateBindingHash,
              ...(body.handshake_id ? { handshake_id: body.handshake_id } : {}),
              ...(body.resource_ref ? { resource_ref: body.resource_ref } : {}),
              ...(body.intent_ref ? { intent_ref: body.intent_ref } : {}),
            },
            context: {
              gate_decision: 'allow',
              delegation_verified: delegationVerified,
              handshake_verified: handshakeVerified,
            },
            policy,
          },
        });

        if (commitResult?.decision !== 'allow' || !commitResult?.commit_id) {
          reasons.push('Pre-authorization did not authorize this action');
          decision = 'deny';
        } else {
          commit_ref = commitResult.commit_id;
        }
      } catch (err) {
        logger.error('[trust/gate] pre-authorization could not be issued:', err);
        reasons.push('Pre-authorization could not be issued');
        decision = 'deny';
      }
    }

    const extensions: {
      action: any;
      display_name: any;
      delegation_verified?: boolean | null;
      value_threshold?: { value_usd: any; escalated_to_strict: boolean };
      handshake_verified?: boolean | null;
      _note?: string;
      commit_ref?: any;
    } = {
      action,
      display_name: result.display_name,
    };

    if (delegation_id) extensions.delegation_verified = delegationVerified;

    if (value_usd) extensions.value_threshold = {
      value_usd,
      escalated_to_strict: value_usd > 10000 && policy !== 'strict',
    };

    if (body.handshake_id) extensions.handshake_verified = handshakeVerified;

    if (decision === 'deny') {
      extensions._note = 'Trust must never be more powerful than appeal.';
    }

    if (commit_ref) extensions.commit_ref = commit_ref;

    return NextResponse.json(buildTrustDecision({
      decision,
      entityId: result.entity_id || entity_id,
      policyUsed: policy,
      confidence: conf,
      reasons,
      warnings,
      appealPath: 'https://emiliaprotocol.ai/appeal',
      contextUsed: undefined,
      profileSummary: {
        confidence: conf,
        evidence_level: ee,
        dispute_rate: disputeRate,
      },
      extensions,
    }));
  } catch (err) {
    logger.error('[trust/gate] error:', err);
    if (err instanceof TrustEvaluationError) return EP_ERRORS.TRUST_UNAVAILABLE();
    return EP_ERRORS.INTERNAL();
  }
}
