// SPDX-License-Identifier: Apache-2.0
// EP enforcement adapter — POST /api/v1/trust-receipts/[receiptId]/execution
//
// #6 The adapter contract has two halves:
//   1. Blocked-until-consume (the consume gate already refuses to record a
//      consume without a valid, bound, authorized signoff — reject-BEFORE-mutation).
//   2. Emit an execution attestation AFTER the mutation, bound to the consumed
//      receipt: proof that the action which actually ran is the action that was
//      authorized. This endpoint is half 2.
//
// It refuses to attest an execution for a receipt that was never consumed
// (you cannot have legitimately executed an unauthorized action), and it REFUSES
// -- while recording EXECUTION DRIFT as evidence rather than hiding it -- when
// executed_action_hash != the approved action_hash, or when a required
// execution-binding contract does not hold. The receipt proves what was
// authorized, the attestation proves what executed, and a drift is a refusal
// with a named reason plus a durable `guard.trust_receipt.execution_drift`
// event, never a 201 'executed' record carrying binding_status 'drift'.
//
// A reporter without the complete canonical action, such as an agent, leaves
// executed_action out and states the values it used as observed_action. A value
// it does not state is recorded as not stated, never as a match
// (lib/execution/outcome-report.ts).
//
// When nothing ran, or nobody knows whether it did, the reporter sends an outcome
// instead of an action: not_executed or indeterminate. Neither gives the approval
// back.

import { NextRequest, NextResponse } from 'next/server';
import { authenticateGuardRequest, isCloudGuardPrincipal } from '@/lib/guard-auth.js';
import { authEntityId } from '@/lib/auth-projections.js';
import { canMutateReceipt } from '@/lib/tenant-binding';
import { getGuardedClient } from '@/lib/write-guard';
import { epProblem } from '@/lib/errors';
import { logger } from '@/lib/logger.js';
import { buildExecutionIntegrity } from '@/lib/execution/integrity.js';
import { verifyExecutionBindingContract } from '@/lib/execution/binding-contract';
import {
  REPORT_EVENTS, compareStatedValues, findReport, outcomeProblem, reportEventId, statementProblem, type ReportedOutcome,
} from '@/lib/execution/outcome-report';
import { readLimitedJson } from '@/lib/http/body-limit';

const MAX_EXECUTION_ATTESTATION_BYTES = 256 * 1024;

const isObject = (value: unknown) => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ receiptId: string }> }
): Promise<NextResponse> {
  try {
    const auth = await authenticateGuardRequest(request);
    if (auth.error) return epProblem(auth.status || 401, auth.code || 'unauthorized', auth.error);

    const { receiptId } = await params;
    if (!/^tr_[a-f0-9]{32}$/.test(receiptId || '')) {
      return epProblem(400, 'invalid_receipt_id', 'receipt_id must match tr_<32-hex>');
    }
    const parsed = await readLimitedJson(request, MAX_EXECUTION_ATTESTATION_BYTES, { invalidValue: {} } as any);
    if (!parsed.ok) {
      const failure = parsed as { ok: false; status: number; code: string; detail: string };
      return epProblem(failure.status, failure.code, failure.detail);
    }
    const body = (parsed as { ok: true; value: any }).value;

    const nothingKnownToRun = body.outcome !== undefined;
    const unclear = nothingKnownToRun ? outcomeProblem(body) : null;
    if (unclear) return epProblem(400, 'invalid_outcome', unclear);
    const statesValues = body.executed_action === undefined && isObject(body.observed_action);
    if (!nothingKnownToRun && !statesValues && !isObject(body.executed_action)) {
      return epProblem(400, 'missing_executed_action', 'executed_action (the canonical action that ran) is required, or observed_action with the values that were used');
    }
    if (!body.executing_system && !statesValues && !nothingKnownToRun) {
      return epProblem(400, 'missing_executing_system', 'executing_system is required');
    }

    const supabase = getGuardedClient();

    const { data: events, error: eventsErr } = await supabase
      .from('audit_events')
      .select('event_type, actor_id, after_state, created_at')
      .eq('target_type', 'trust_receipt')
      .eq('target_id', receiptId)
      .order('created_at', { ascending: true });

    if (eventsErr) {
      logger.error('[guard] execution: load events failed:', eventsErr);
      return epProblem(500, 'internal_error', 'Failed to load receipt');
    }
    if (!events || events.length === 0) {
      return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
    }

    const created = events.find((e) => e.event_type === 'guard.trust_receipt.created');
    if (!created) return epProblem(500, 'corrupted_receipt', 'Receipt missing creation event');
    if (isCloudGuardPrincipal(auth)) {
      const permissions = Array.isArray(auth.permissions) ? auth.permissions : [];
      if (!permissions.includes('admin') && !permissions.includes('receipt.execute')) {
        return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
      }
    }
    if (!canMutateReceipt(auth, {
      organizationId: created.after_state?.organization_id,
      creatorActorId: created.actor_id,
    }, 'receipt.execute')) {
      return epProblem(404, 'receipt_not_found', `Trust receipt ${receiptId} not found`);
    }
    if (created.after_state?.enforcement_mode === 'observe') {
      return epProblem(
        409,
        'observe_receipt_not_authority',
        'Observe-mode receipts are telemetry and cannot support an execution attestation',
      );
    }

    // Half 1 of the contract: you cannot attest execution of an action that was
    // never authorized + consumed. Reject-before-mutation is enforced at consume;
    // here we require that consume already happened.
    const consumed = events.find((e) => e.event_type === 'guard.trust_receipt.consumed');
    if (!consumed) {
      return epProblem(409, 'receipt_not_consumed', 'Receipt must be consumed before an execution can be attested');
    }
    if (findReport(events)) {
      return epProblem(409, 'execution_already_attested', 'An execution attestation already exists for this receipt');
    }

    const record = (outcome: ReportedOutcome, report: Record<string, unknown>) => recordReport(supabase, auth, receiptId, outcome, report);
    if (nothingKnownToRun) {
      const problem = await record(body.outcome, {
        executing_system: body.executing_system || consumed.after_state?.consumed_by_system || null,
        execution_id: body.execution_id || null,
        reason: body.reason ?? null,
      });
      return problem ?? NextResponse.json({
        receipt_id: receiptId,
        status: body.outcome,
        reason: body.reason ?? null,
        approved_action_hash: created.after_state.action_hash,
      }, { status: 201 });
    }
    if (statesValues) {
      return await recordStatedValues({ record, receiptId, body, approved: created.after_state, consumed: consumed.after_state });
    }

    // Half 2: bind what executed to what was approved. binding_status is 'match'
    // when the executed action canonicalizes to the approved action_hash, else 'drift'.
    const approvedActionHash = created.after_state.action_hash;
    // buildExecutionIntegrity (lib/execution/integrity.ts) conditionally sets
    // execution_id/executed_at on its returned object via property assignment
    // rather than the object literal, so TS's inferred return type omits them
    // even though they are set whenever executionId/executedAt are supplied
    // (as they always are here). Widen the annotation to match reality.
    const attestation: ReturnType<typeof buildExecutionIntegrity> & {
      execution_id?: any;
      executed_at?: any;
    } = buildExecutionIntegrity({
      approvedActionHash,
      executedAction: body.executed_action,
      executionId: body.execution_id,
      executedAt: body.executed_at || new Date().toISOString(),
    });
    const executionBinding = created.after_state.execution_binding || null;
    if (executionBinding?.required === true
      && (!body.observed_action || typeof body.observed_action !== 'object' || Array.isArray(body.observed_action))) {
      return epProblem(
        400,
        'missing_observed_action',
        'observed_action is required when the receipt carries a required execution binding',
      );
    }
    const bindingCheck = verifyExecutionBindingContract({
      contract: executionBinding,
      observedAction: body.observed_action || body.executed_action,
      executedAction: body.executed_action,
    });
    // The check above fills a value the executor did not observe from
    // executed_action, so say which ones it did observe.
    const { as_approved, not_stated } = executionBinding
      ? compareStatedValues(executionBinding, body.observed_action || body.executed_action)
      : { as_approved: null, not_stated: null };
    const report = {
      executing_system: body.executing_system,
      execution_id: attestation.execution_id || null,
      executed_at: attestation.executed_at || null,
      executed_action_hash: attestation.executed_action_hash,
      binding_status: attestation.binding_status,
      as_approved,
      not_stated,
      execution_binding_check: bindingCheck,
      execution_integrity: attestation,
    };

    // A hash mismatch is NEVER a successful execution record. Gating this on
    // `executionBinding?.required === true` meant a receipt with no binding
    // contract -- the common case -- had its drift written as
    // `guard.trust_receipt.executed` with binding_status 'drift' and answered
    // 201 with only a logger.warn: the audit trail then read "executed" for an
    // action that is not the action the receipt authorized, and the
    // `execution_drift_refused` conformance check this project publishes in
    // public/.well-known/agent-action-control.json was not what the route did.
    // Refuse on either failure, regardless of the required flag: a re-derived
    // hash mismatch (binding_status 'drift') or a failed high-risk
    // observed-field contract. Both record the drift as evidence first.
    const driftRefused = attestation.binding_status !== 'match' || !bindingCheck.ok;
    if (driftRefused) {
      const driftCode = attestation.binding_status !== 'match'
        ? 'execution_action_drift'
        : 'execution_binding_mismatch';
      const driftDetail = attestation.binding_status !== 'match'
        ? 'The executed action does not hash to the action the receipt authorized'
        : 'Observed high-risk execution fields do not match the authorized receipt';
      const problem = await record('execution_drift', report);
      if (problem) return problem;
      logger.warn(`[guard] execution: DRIFT refused on receipt ${receiptId} (${driftCode})`);
      return epProblem(
        409,
        driftCode,
        driftDetail,
        {
          binding_status: attestation.binding_status,
          execution_binding_check: bindingCheck,
          executed_action_hash: attestation.executed_action_hash,
          approved_action_hash: approvedActionHash,
        },
      );
    }

    const problem = await record('executed', report);
    if (problem) return problem;

    return NextResponse.json({
      receipt_id: receiptId,
      status: 'executed',
      binding_status: attestation.binding_status,
      executed_action_hash: attestation.executed_action_hash,
      approved_action_hash: approvedActionHash,
      as_approved,
      not_stated,
      execution_binding_check: bindingCheck,
      execution_integrity: attestation,
    }, { status: 201 });
  } catch (err) {
    logger.error('[guard] POST execution error:', err);
    return epProblem(500, 'internal_error', 'Execution attestation failed');
  }
}

/** Put the one report of a receipt on file. The answer is the problem, or null. */
async function recordReport(
  supabase: ReturnType<typeof getGuardedClient>, auth: unknown, receiptId: string, outcome: ReportedOutcome, report: Record<string, unknown>,
): Promise<NextResponse | null> {
  const { error } = await supabase.from('audit_events').insert({
    id: reportEventId(receiptId),
    event_type: REPORT_EVENTS[outcome],
    actor_id: authEntityId(auth),
    actor_type: 'system',
    target_type: 'trust_receipt',
    target_id: receiptId,
    action: { executed: 'execute', execution_drift: 'reject_execution', not_executed: 'report_not_executed', indeterminate: 'report_indeterminate' }[outcome],
    before_state: { receipt_status: 'consumed' },
    after_state: { receipt_status: outcome, ...report },
  });
  if (!error) return null;
  if (error.code === '23505') {
    return epProblem(409, 'execution_already_attested', 'An execution attestation already exists for this receipt');
  }
  logger.error('[guard] execution: audit insert failed:', error);
  return epProblem(500, 'internal_error', `Failed to record execution ${outcome === 'execution_drift' ? 'drift' : 'attestation'}`);
}

/** Record a report that states values instead of the complete canonical action. */
async function recordStatedValues({ record, receiptId, body, approved, consumed }: {
  record: (outcome: ReportedOutcome, report: Record<string, unknown>) => Promise<NextResponse | null>;
  receiptId: string;
  body: any;
  approved: any;
  consumed: any;
}): Promise<NextResponse> {
  const contract = approved.execution_binding;
  const malformed = statementProblem(contract, body.observed_action);
  if (malformed) return epProblem(400, 'invalid_observed_action', malformed);

  const { as_approved, different, not_stated } = compareStatedValues(contract, body.observed_action);
  const drift = different.length > 0;
  const binding_status = drift ? 'drift' : not_stated.length > 0 ? 'partly_stated' : 'match';
  const problem = await record(drift ? 'execution_drift' : 'executed', {
    // Whoever reports need not be who ran it. That is the system that used the receipt.
    executing_system: body.executing_system || consumed?.consumed_by_system || null,
    execution_id: body.execution_id || null,
    executed_at: body.executed_at || new Date().toISOString(),
    // No canonical action was reported, so there is no hash of one.
    executed_action_hash: null,
    binding_status,
    as_approved,
    different,
    not_stated,
    stated_values: body.observed_action,
  });
  if (problem) return problem;

  const comparison = { binding_status, as_approved, not_stated, approved_action_hash: approved.action_hash };
  if (drift) {
    logger.warn(`[guard] execution: DRIFT refused on receipt ${receiptId} (execution_binding_mismatch)`);
    return epProblem(409, 'execution_binding_mismatch',
      `What was reported is not what the receipt authorized: ${different.join(', ')}`, { ...comparison, different });
  }
  return NextResponse.json({ receipt_id: receiptId, status: 'executed', ...comparison }, { status: 201 });
}
