/**
 * EP Canonical Write Engine — single function for every trust-changing write.
 * Enforces: idempotency, fraud checks, provenance validation, materialization.
 * @license Apache-2.0
 */

import { getServiceClient } from '@/lib/supabase';
import { createReceipt, type CreateReceiptResult } from '@/lib/create-receipt';
import { fetchDisputedReceiptIds } from '@/lib/disputed-receipts';
import { lookupFailed, ProtocolWriteError } from '@/lib/errors';
import { logger } from './logger.js';

/** Actor shape accepted by the dispute/report write paths (auth-projection actor). */
export interface WriterActor {
  id: string;
  entity_id?: string;
  [key: string]: unknown;
}

// ── Internal helpers ─────────────────────────────────────────────────────────

/** Retry with exponential backoff. */
async function withRetry<T>(fn: () => Promise<T>, maxAttempts: number = 3, baseDelayMs: number = 200): Promise<T | undefined> {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (e) {
      if (attempt === maxAttempts) throw e;
      await new Promise(r => setTimeout(r, baseDelayMs * attempt));
    }
  }
  return undefined;
}

/**
 * Recompute scores via SQL RPC and update the entity row.
 * Trust-bearing: MUST fail closed — stale scores after reversal = wrong penalties.
 */
async function recomputeAndPersistScores(supabase: any, entityId: string): Promise<any> {
  const now = new Date().toISOString();
  const { data: newScore, error: scoreError } = await supabase.rpc('compute_emilia_score', {
    p_entity_id: entityId,
  });
  if (scoreError) {
    throw new ProtocolWriteError(
      `Score recomputation failed: ${scoreError.message}`,
      { code: 'SCORE_RECOMPUTATION_FAILED', cause: scoreError }
    );
  }
  if (newScore !== null && newScore !== undefined) {
    const { error: updateError } = await supabase
      .from('entities')
      .update({ emilia_score: newScore, updated_at: now })
      .eq('id', entityId);
    if (updateError) {
      throw new ProtocolWriteError(
        `Score update failed: ${updateError.message}`,
        { code: 'SCORE_UPDATE_FAILED', cause: updateError }
      );
    }
  }
  return newScore;
}

/**
 * Update a receipt's dispute_status (and optionally graph_weight). The dispute is saved
 * by now, so a failure here is logged for the operator and does not change the answer.
 */
async function updateReceiptDisputeStatus(
  supabase: any,
  receiptId: string,
  disputeId: string,
  disputeStatus: string | null,
  graphWeight?: number,
): Promise<void> {
  const patch: { dispute_status: string | null; graph_weight?: number } = { dispute_status: disputeStatus };
  if (graphWeight !== undefined) patch.graph_weight = graphWeight;
  const { error } = await supabase.from('receipts').update(patch).eq('receipt_id', receiptId);
  if (error) {
    logger.error('[canonical-writer] receipt not updated after a dispute change', {
      receipt_id: receiptId, dispute_id: disputeId, ...patch, error: error.message,
    });
  }
}


// ── Trust profile materialization ────────────────────────────────────────────

/** Materialize (cache) the full trust snapshot on the entity row. */
async function materializeTrustProfile(entityDbId: string): Promise<void> {
  if (!entityDbId) return;
  const supabase = getServiceClient();

  const { data: newScore, error: scoreError } = await supabase.rpc('compute_emilia_score', {
    p_entity_id: entityDbId,
  });
  if (scoreError) {
    throw new ProtocolWriteError(
      `Trust materialization failed — score recomputation error: ${scoreError.message}`,
      { code: 'MATERIALIZATION_SCORE_FAILED', cause: scoreError }
    );
  }

  const { data: receipts, error: receiptsError } = await supabase
    .from('receipts')
    .select('*')
    .eq('entity_id', entityDbId)
    .order('created_at', { ascending: false })
    .limit(200);
  if (receiptsError) {
    throw new ProtocolWriteError(
      `Trust materialization failed — receipt fetch error: ${receiptsError.message}`,
      { code: 'MATERIALIZATION_RECEIPTS_FAILED', cause: receiptsError }
    );
  }

  const { computeTrustProfile } = await import('@/lib/scoring-v2');
  const { data: entity, error: entityError } = await supabase
    .from('entities')
    .select('*')
    .eq('id', entityDbId)
    .single();
  if (entityError) {
    throw new ProtocolWriteError(
      `Trust materialization failed — entity fetch error: ${entityError.message}`,
      { code: 'MATERIALIZATION_ENTITY_FAILED', cause: entityError }
    );
  }

  const disputedReceiptIds = await fetchDisputedReceiptIds(entityDbId).catch((error) => {
    throw new ProtocolWriteError(
      `Trust materialization failed — dispute fetch error: ${error.message}`,
      { code: 'MATERIALIZATION_DISPUTES_FAILED', cause: error }
    );
  });
  const profile = computeTrustProfile(receipts || [], entity || {}, disputedReceiptIds);

  const now = new Date().toISOString();
  const snapshot = {
    score: profile.score,
    confidence: profile.confidence,
    effectiveEvidence: profile.effectiveEvidence,
    uniqueSubmitters: profile.uniqueSubmitters,
    receiptCount: profile.receiptCount,
    profile: profile.profile,
    anomaly: profile.anomaly,
  };

  await withRetry(async () => {
    const { error: updateError } = await supabase
      .from('entities')
      .update({
        emilia_score: newScore ?? profile.score,
        trust_snapshot: snapshot,
        trust_materialized_at: now,
        updated_at: now,
      })
      .eq('id', entityDbId);
    if (updateError) {
      throw new ProtocolWriteError(
        `Trust materialization failed — snapshot update error: ${updateError.message}`,
        { code: 'MATERIALIZATION_UPDATE_FAILED', cause: updateError }
      );
    }
  });

}

export { materializeTrustProfile };

/**
 * Stores the profile again after a dispute has changed what a receipt counts,
 * because the evaluator uses a stored profile for five minutes. The change of
 * the dispute stands even when this fails.
 */
async function refreshTrustProfile(entityDbId: string): Promise<void> {
  try {
    await materializeTrustProfile(entityDbId);
  } catch (error: any) {
    logger.error('Trust profile not refreshed after a dispute', { entity_id: entityDbId, error: error.message });
  }
}

// ── Receipt submission ───────────────────────────────────────────────────────

export interface CanonicalSubmitReceiptParams {
  entity_id: string;
  transaction_ref: string;
  transaction_type: string;
  delivery_accuracy?: number | null;
  product_accuracy?: number | null;
  price_integrity?: number | null;
  return_processing?: number | null;
  agent_satisfaction?: number | null;
  agent_behavior?: string | null;
  claims?: Record<string, unknown> | null;
  evidence?: Record<string, unknown>;
  context?: unknown;
  provenance_tier?: string;
  request_bilateral?: boolean;
}

/** Raw (pre-normalization) auto-receipt input; see canonicalSubmitAutoReceipt. */
export interface CanonicalSubmitAutoReceiptParams {
  entity_id: string;
  transaction_ref: string;
  transaction_type?: string;
  delivery_accuracy?: number | null;
  product_accuracy?: number | null;
  price_integrity?: number | null;
  return_processing?: number | null;
  agent_satisfaction?: number | null;
  agent_behavior?: string | null;
  outcome?: { completed?: boolean; error_occurred?: boolean };
  claims?: Record<string, unknown> | null;
  evidence?: Record<string, unknown>;
  context?: unknown;
  [key: string]: unknown;
}

/** Submit a receipt through the canonical write path. */
export async function canonicalSubmitReceipt(
  params: CanonicalSubmitReceiptParams,
  submitterEntity: any,
): Promise<CreateReceiptResult> {
  const result = await createReceipt({
    targetEntitySlug: params.entity_id,
    submitter: submitterEntity,
    transactionRef: params.transaction_ref,
    transactionType: params.transaction_type,
    signals: {
      delivery_accuracy: params.delivery_accuracy ?? null,
      product_accuracy: params.product_accuracy ?? null,
      price_integrity: params.price_integrity ?? null,
      return_processing: params.return_processing ?? null,
      agent_satisfaction: params.agent_satisfaction ?? null,
    },
    agentBehavior: params.agent_behavior || null,
    claims: params.claims || null,
    evidence: params.evidence || {},
    context: params.context || null,
    provenanceTier: params.provenance_tier || 'self_attested',
    requestBilateral: params.request_bilateral || false,
  } as any);

  if (result.error) return result;

  if (!result.deduplicated) {
    await materializeTrustProfile(result.receipt?.entity_id);
  }

  return result;
}

/** Submit an auto-generated receipt. Normalizes then delegates to canonicalSubmitReceipt. */
export async function canonicalSubmitAutoReceipt(
  raw: CanonicalSubmitAutoReceiptParams,
  submitterEntity: any,
): Promise<CreateReceiptResult> {
  let agentBehavior = raw.agent_behavior || null;
  if (!agentBehavior && raw.outcome) {
    if (raw.outcome.completed === true) agentBehavior = 'completed';
    else if (raw.outcome.error_occurred === true) agentBehavior = 'abandoned';
  }

  return canonicalSubmitReceipt({
    entity_id: raw.entity_id,
    transaction_ref: raw.transaction_ref,
    transaction_type: raw.transaction_type || 'service',
    delivery_accuracy: raw.delivery_accuracy ?? null,
    product_accuracy: raw.product_accuracy ?? null,
    price_integrity: raw.price_integrity ?? null,
    return_processing: raw.return_processing ?? null,
    agent_satisfaction: raw.agent_satisfaction ?? null,
    agent_behavior: agentBehavior,
    claims: raw.claims || null,
    evidence: raw.evidence || {},
    context: raw.context || null,
    provenance_tier: 'self_attested',
    request_bilateral: false,
  }, submitterEntity);
}


// ── Bilateral confirmation ───────────────────────────────────────────────────

export interface BilateralConfirmResult {
  error?: string;
  status?: number;
  receipt_id?: string;
  bilateral_status?: string;
  provenance_tier?: string;
}

/** Confirm or dispute a bilateral receipt. */
export async function canonicalBilateralConfirm(
  receiptId: string,
  confirmingEntityId: string,
  confirm: boolean,
): Promise<BilateralConfirmResult> {
  const supabase = getServiceClient();
  const now = new Date().toISOString();

  const { data: receipt, error: receiptError } = await supabase
    .from('receipts')
    .select('receipt_id, entity_id, submitted_by, bilateral_status, confirmation_deadline')
    .eq('receipt_id', receiptId)
    .maybeSingle();

  if (receiptError) return { error: 'Could not load bilateral receipt state', status: 503 };
  if (!receipt) return { error: 'Receipt not found', status: 404 };
  if (receipt.entity_id !== confirmingEntityId) {
    return { error: 'Only the subject entity can confirm', status: 403 };
  }
  if (receipt.submitted_by === confirmingEntityId) {
    return { error: 'The receipt submitter cannot confirm their own receipt', status: 403 };
  }
  if (receipt.bilateral_status !== 'pending_confirmation') {
    return { error: `Status is '${receipt.bilateral_status}', not pending`, status: 409 };
  }
  const deadlineMs = receipt.confirmation_deadline === null
    ? null
    : Date.parse(receipt.confirmation_deadline);
  if (deadlineMs !== null && !Number.isFinite(deadlineMs)) {
    return { error: 'Receipt confirmation deadline is malformed', status: 503 };
  }
  if (deadlineMs !== null && deadlineMs < Date.parse(now)) {
    const { data: expired, error: expireError } = await supabase
      .from('receipts')
      .update({ bilateral_status: 'expired' })
      .eq('receipt_id', receiptId)
      .eq('entity_id', confirmingEntityId)
      .neq('submitted_by', confirmingEntityId)
      .eq('bilateral_status', 'pending_confirmation')
      .lt('confirmation_deadline', now)
      .select('receipt_id')
      .maybeSingle();
    if (expireError) return { error: 'Could not persist bilateral receipt expiry', status: 503 };
    if (!expired) return { error: 'Receipt state changed before expiry could commit', status: 409 };
    return { error: 'Confirmation deadline expired', status: 410 };
  }

  const transition = supabase
    .from('receipts')
    .update(confirm ? {
      bilateral_status: 'confirmed',
      provenance_tier: 'bilateral',
      confirmed_by: confirmingEntityId,
      confirmed_at: now,
    } : {
      bilateral_status: 'disputed',
      confirmed_by: confirmingEntityId,
      confirmed_at: now,
    })
    .eq('receipt_id', receiptId)
    .eq('entity_id', confirmingEntityId)
    .neq('submitted_by', confirmingEntityId)
    .eq('bilateral_status', 'pending_confirmation');
  // One plain condition on the deadline read above, not or(): PostgREST before
  // 14.4 applies an or() to the updated row as well, does not find the column
  // there and refuses the update.
  const { data: committed, error: transitionError } = await (deadlineMs === null
    ? transition.is('confirmation_deadline', null)
    : transition.gte('confirmation_deadline', now))
    .select('receipt_id, bilateral_status, provenance_tier')
    .maybeSingle();
  if (transitionError) return { error: 'Could not persist bilateral receipt transition', status: 503 };
  if (!committed) return { error: 'Receipt state changed and is no longer pending confirmation', status: 409 };

  if (confirm) {
    await materializeTrustProfile(receipt.entity_id);
    return { receipt_id: receiptId, bilateral_status: 'confirmed', provenance_tier: 'bilateral' };
  }

  return { receipt_id: receiptId, bilateral_status: 'disputed', provenance_tier: 'self_attested' };
}


// ── Disputes ─────────────────────────────────────────────────────────────────

/** A lookup failed. Never report that as a missing record: nobody knows whether it is. */
function unavailable(what: string, error: unknown): { error: string; status: number } {
  logger.error(`[canonical-writer] ${what} lookup failed:`, error);
  return { error: `Could not look up the ${what}. Try again later.`, status: 503 };
}

/**
 * The database did not confirm a change to a dispute. Never report that as done.
 * It may have been made all the same, if only the answer was lost.
 */
function unsaved(what: string, error: unknown): { error: string; status: number } {
  logger.error(`[canonical-writer] ${what} could not be saved:`, error);
  return { error: `Could not save the ${what}. Look up the dispute before you send it again.`, status: 503 };
}

export interface FileDisputeParams {
  receipt_id: string;
  reason: string;
  description?: string | null;
  evidence?: Record<string, unknown> | null;
}

export interface FileDisputeResult {
  error?: string;
  status?: number;
  existing_dispute?: unknown;
  _raw?: unknown;
  dispute_id?: string;
  receipt_id?: string;
  reason?: string;
  filed_by_type?: string;
  response_deadline?: unknown;
}

/** File a dispute. Enforces deduplication and filer type classification. */
export async function canonicalFileDispute(params: FileDisputeParams, filerEntity: WriterActor): Promise<FileDisputeResult> {
  const supabase = getServiceClient();
  const { randomBytes } = await import('crypto');

  const { data: receipt, error: receiptError } = await supabase
    .from('receipts')
    .select('receipt_id, entity_id, submitted_by')
    .eq('receipt_id', params.receipt_id)
    .maybeSingle();

  if (lookupFailed(receiptError)) return unavailable('receipt', receiptError);
  if (!receipt) return { error: 'Receipt not found', status: 404 };

  const { data: existing, error: existingError } = await supabase
    .from('disputes')
    .select('dispute_id, status')
    .eq('receipt_id', params.receipt_id)
    .in('status', ['open', 'under_review'])
    .limit(1);

  if (existingError) return unavailable('dispute', existingError);
  if (existing && existing.length > 0) {
    return { error: 'This receipt already has an active dispute', existing_dispute: existing[0].dispute_id, status: 409 };
  }

  let filedByType = 'third_party';
  if (filerEntity.id === receipt.entity_id) filedByType = 'receipt_subject';
  else if (filerEntity.id === receipt.submitted_by) filedByType = 'affected_entity';

  const disputeId = `ep_disp_${randomBytes(16).toString('hex')}`;

  const { data: dispute, error: insertError } = await supabase
    .from('disputes')
    .insert({
      dispute_id: disputeId,
      receipt_id: params.receipt_id,
      entity_id: receipt.entity_id,
      filed_by: filerEntity.id,
      filed_by_type: filedByType,
      reason: params.reason,
      description: params.description || null,
      evidence: params.evidence || null,
    })
    .select()
    .single();

  if (insertError) return { error: 'Failed to file dispute', status: 500, _raw: insertError };

  await updateReceiptDisputeStatus(supabase, params.receipt_id, dispute.dispute_id, 'challenged');
  await refreshTrustProfile(receipt.entity_id);

  return {
    dispute_id: dispute.dispute_id,
    receipt_id: dispute.receipt_id,
    status: dispute.status,
    reason: dispute.reason,
    filed_by_type: filedByType,
    response_deadline: dispute.response_deadline,
  };
}

export interface RespondDisputeResult {
  error?: string;
  status?: number | string;
  dispute_id?: string;
}

/** Respond to a dispute. Only receipt submitter can respond, with deadline check. */
export async function canonicalRespondDispute(
  disputeId: string,
  responderId: string,
  response: string,
  evidence: Record<string, unknown> | null | undefined,
): Promise<RespondDisputeResult> {
  const supabase = getServiceClient();
  const now = new Date().toISOString();

  const { data: dispute, error: lookupError } = await supabase
    .from('disputes')
    .select('*, receipt:receipts!disputes_receipt_id_fkey(submitted_by)')
    .eq('dispute_id', disputeId)
    .maybeSingle();

  if (lookupFailed(lookupError)) return unavailable('dispute', lookupError);
  if (!dispute) return { error: 'Dispute not found', status: 404 };
  if (dispute.receipt?.submitted_by !== responderId) {
    return { error: 'Only the entity that submitted the disputed receipt can respond', status: 403 };
  }
  if (dispute.status !== 'open') {
    return { error: `Dispute is ${dispute.status}, not open for response`, status: 409 };
  }
  if (new Date(dispute.response_deadline) < new Date()) {
    return { error: 'Response deadline has passed (7 days from filing)', status: 410 };
  }

  const { error: updateError } = await supabase
    .from('disputes')
    .update({ response, response_evidence: evidence || null, responded_at: now, status: 'under_review', updated_at: now })
    .eq('dispute_id', disputeId);
  if (updateError) return unsaved('dispute response', updateError);

  await updateReceiptDisputeStatus(supabase, dispute.receipt_id, disputeId, 'under_review');

  return { dispute_id: disputeId, status: 'under_review' };
}

export interface ResolveDisputeResult {
  error?: string;
  status?: number;
  dispute_id?: string;
  resolution?: string;
  resolved_at?: string;
}

/** Resolve a dispute. Recomputes scores on reversal and rematerializes. */
export async function canonicalResolveDispute(
  disputeId: string,
  resolution: string,
  rationale: string,
  operatorId: string,
): Promise<ResolveDisputeResult> {
  const supabase = getServiceClient();
  const now = new Date().toISOString();

  const { data: dispute, error: lookupError } = await supabase
    .from('disputes')
    .select('*')
    .eq('dispute_id', disputeId)
    .maybeSingle();

  if (lookupFailed(lookupError)) return unavailable('dispute', lookupError);
  if (!dispute) return { error: 'Dispute not found', status: 404 };
  if (!['open', 'under_review'].includes(dispute.status)) {
    return { error: `Dispute is already ${dispute.status}`, status: 409 };
  }

  const validResolutions = ['upheld', 'reversed', 'dismissed'];
  if (!validResolutions.includes(resolution)) {
    return { error: `resolution must be one of: ${validResolutions.join(', ')}`, status: 400 };
  }

  const { error: updateError } = await supabase
    .from('disputes')
    .update({
      status: resolution,
      resolution,
      resolution_rationale: rationale,
      resolved_by: operatorId,
      resolved_at: now,
      updated_at: now,
    })
    .eq('dispute_id', disputeId);
  if (updateError) return unsaved('resolution', updateError);

  if (resolution === 'reversed') {
    await updateReceiptDisputeStatus(supabase, dispute.receipt_id, disputeId, 'reversed', 0.0);
    await recomputeAndPersistScores(supabase, dispute.entity_id);
    await materializeTrustProfile(dispute.entity_id);
  } else {
    await updateReceiptDisputeStatus(supabase, dispute.receipt_id, disputeId, resolution);
    await refreshTrustProfile(dispute.entity_id);
  }

  return { dispute_id: disputeId, resolution, resolved_at: now };
}

export interface WithdrawDisputeResult {
  error?: string;
  status?: number | string;
  dispute_id?: string;
  _message?: string;
}

/**
 * Withdraw a dispute. Only the filer can withdraw, and only from open state.
 */
export async function canonicalWithdrawDispute(disputeId: string, withdrawerEntity: WriterActor): Promise<WithdrawDisputeResult> {
  const supabase = getServiceClient();
  const now = new Date().toISOString();

  const { data: dispute, error: lookupError } = await supabase
    .from('disputes')
    .select('*')
    .eq('dispute_id', disputeId)
    .maybeSingle();

  if (lookupFailed(lookupError)) return unavailable('dispute', lookupError);
  if (!dispute) return { error: 'Dispute not found', status: 404 };
  if (dispute.status !== 'open') {
    return { error: `Cannot withdraw — dispute is "${dispute.status}", not "open".`, status: 409 };
  }
  if (dispute.filed_by !== withdrawerEntity.id) {
    return { error: 'Only the filer can withdraw a dispute.', status: 403 };
  }

  const { error: updateError } = await supabase
    .from('disputes')
    .update({ status: 'withdrawn', updated_at: now })
    .eq('dispute_id', disputeId);
  if (updateError) return unsaved('withdrawal', updateError);

  await updateReceiptDisputeStatus(supabase, dispute.receipt_id, disputeId, null);
  await refreshTrustProfile(dispute.entity_id);

  return { dispute_id: disputeId, status: 'withdrawn', _message: 'Dispute withdrawn.' };
}


// ── Appeals ──────────────────────────────────────────────────────────────────

export interface AppealDisputeResult {
  error?: string;
  status?: number | string;
  dispute_id?: string;
  appealed_at?: string;
  _message?: string;
}

/** Appeal a dispute resolution. Any affected party can appeal. */
export async function canonicalAppealDispute(
  disputeId: string,
  appealerEntity: WriterActor,
  reason: string,
  evidence: Record<string, unknown> | null | undefined,
): Promise<AppealDisputeResult> {
  const supabase = getServiceClient();
  const now = new Date().toISOString();

  const { data: dispute, error: lookupError } = await supabase
    .from('disputes')
    .select('*')
    .eq('dispute_id', disputeId)
    .maybeSingle();

  if (lookupFailed(lookupError)) return unavailable('dispute', lookupError);
  if (!dispute) return { error: 'Dispute not found', status: 404 };
  if (!['upheld', 'reversed', 'dismissed'].includes(dispute.status)) {
    return { error: `Cannot appeal a dispute in state "${dispute.status}". Only upheld, reversed, or dismissed disputes may be appealed.`, status: 409 };
  }

  const isParty = [dispute.entity_id, dispute.filed_by].includes(appealerEntity.id);
  if (!isParty) {
    return { error: 'Only dispute participants may appeal a resolution.', status: 403 };
  }
  if (!reason || reason.trim().length < 10) {
    return { error: 'Appeal reason must be at least 10 characters.', status: 400 };
  }

  const { error: updateError } = await supabase
    .from('disputes')
    .update({
      status: 'appealed',
      appeal_reason: reason,
      appeal_evidence: evidence || null,
      appealed_at: now,
      appealed_by: appealerEntity.id,
      updated_at: now,
    })
    .eq('dispute_id', disputeId);

  if (updateError) {
    logger.error('Appeal update error:', updateError);
    return { error: 'Failed to file appeal', status: 500 };
  }

  await updateReceiptDisputeStatus(supabase, dispute.receipt_id, disputeId, 'appealed');

  return {
    dispute_id: disputeId,
    status: 'appealed',
    appealed_at: now,
    _message: 'Appeal filed. An appeal reviewer will evaluate the original resolution.',
  };
}

export interface ResolveAppealResult {
  error?: string;
  status?: number | string;
  dispute_id?: string;
  appeal_resolved_at?: string;
  original_resolution?: string;
  _message?: string;
}

/** Resolve an appeal. Operator-level action. */
export async function canonicalResolveAppeal(
  disputeId: string,
  resolution: string,
  rationale: string,
  operatorId: string,
): Promise<ResolveAppealResult> {
  const supabase = getServiceClient();
  const now = new Date().toISOString();

  const { data: dispute, error: lookupError } = await supabase
    .from('disputes')
    .select('*')
    .eq('dispute_id', disputeId)
    .maybeSingle();

  if (lookupFailed(lookupError)) return unavailable('dispute', lookupError);
  if (!dispute) return { error: 'Dispute not found', status: 404 };
  if (dispute.status !== 'appealed') {
    return { error: `Cannot resolve appeal — dispute is in state "${dispute.status}", not "appealed".`, status: 409 };
  }

  const validResolutions = ['appeal_upheld', 'appeal_reversed', 'appeal_dismissed'];
  if (!validResolutions.includes(resolution)) {
    return { error: `resolution must be one of: ${validResolutions.join(', ')}`, status: 400 };
  }

  const { error: updateError } = await supabase
    .from('disputes')
    .update({
      status: resolution,
      appeal_resolution: resolution,
      appeal_rationale: rationale,
      appeal_resolved_by: operatorId,
      appeal_resolved_at: now,
      updated_at: now,
    })
    .eq('dispute_id', disputeId);
  if (updateError) return unsaved('appeal resolution', updateError);

  if (resolution === 'appeal_reversed') {
    // Determine new graph_weight based on what the original resolution was
    const newWeight = dispute.resolution === 'upheld' ? 0.0 : 1.0;
    await updateReceiptDisputeStatus(supabase, dispute.receipt_id, disputeId, 'appeal_reversed', newWeight);
    await recomputeAndPersistScores(supabase, dispute.entity_id);
    await materializeTrustProfile(dispute.entity_id);
  } else {
    await updateReceiptDisputeStatus(supabase, dispute.receipt_id, disputeId, resolution);
  }

  return {
    dispute_id: disputeId,
    status: resolution,
    appeal_resolved_at: now,
    original_resolution: dispute.resolution,
    _message: resolution === 'appeal_reversed'
      ? 'Appeal granted — original resolution overturned. Trust state recomputed.'
      : 'Appeal resolved — original resolution stands.',
  };
}


// ── Human reports ────────────────────────────────────────────────────────────

export interface FileReportParams {
  entity_id: string;
  report_type: string;
  description?: unknown;
  contact_email?: string | null;
  evidence?: Record<string, unknown> | null;
  reporter_ip_hash?: string | null;
}

export interface FileReportResult {
  error?: string;
  status?: number;
  _raw?: unknown;
  report_id?: string;
  entity_id?: string;
  display_name?: string | null;
}

/** File a human report. No auth required — creates review objects, not trust changes. */
export async function canonicalFileReport(params: FileReportParams): Promise<FileReportResult> {
  const supabase = getServiceClient();
  const { randomBytes } = await import('crypto');

  const { data: entity, error: entityError } = await supabase
    .from('entities')
    .select('id, entity_id, display_name')
    .eq('entity_id', params.entity_id)
    .maybeSingle();

  if (lookupFailed(entityError)) return unavailable('entity', entityError);
  if (!entity) return { error: 'Entity not found', status: 404 };

  const reportId = `ep_rpt_${randomBytes(16).toString('hex')}`;

  const reportRow: Record<string, unknown> = {
    report_id: reportId,
    entity_id: entity.id,
    report_type: params.report_type,
    description: typeof params.description === 'string' ? params.description : '',
    contact_email: params.contact_email || null,
    evidence: params.evidence || null,
    reporter_ip_hash: params.reporter_ip_hash || null,
  };

  let { error: insertError } = await supabase
    .from('trust_reports')
    .insert(reportRow);

  // Older deployments may not have migration 030's reporter_ip_hash column yet.
  // Filing the report is more important than IP-throttling metadata, so retry
  // once with the base schema and keep the route live while migration drift is
  // corrected.
  if (insertError && /reporter_ip_hash/i.test(String(insertError.message || insertError.details || insertError.hint || ''))) {
    const baseReportRow = { ...reportRow };
    delete baseReportRow.reporter_ip_hash;
    ({ error: insertError } = await supabase
      .from('trust_reports')
      .insert(baseReportRow));
  }

  if (insertError) return { error: 'Failed to file report', status: 500, _raw: insertError };

  return {
    report_id: reportId,
    entity_id: params.entity_id,
    display_name: entity.display_name,
  };
}
