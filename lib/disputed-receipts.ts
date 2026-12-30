// SPDX-License-Identifier: Apache-2.0
import { TrustEvaluationError } from '@/lib/errors';
import { getServiceClient } from '@/lib/supabase';

/** A URL holds the ids of one request, so they are asked for in parts. */
const IDS_PER_REQUEST = 100;

async function rows(query: PromiseLike<{ data: any[] | null; error: any }>): Promise<any[]> {
  const { data, error } = await query;
  if (error) {
    throw new TrustEvaluationError(
      `Disputes lookup failed: ${error.message}`, { status: 503, code: 'DISPUTES_LOOKUP_FAILED', cause: error });
  }
  return data || [];
}

/** How canonicalFileDispute marks the dispute of a party to the receipt. */
const BY_A_PARTY = ['affected_entity', 'receipt_subject'];
/** The schema knows disputes of an operator. No route files one yet. */
const BY_AN_OPERATOR = 'human_operator';

/**
 * The receipts about an entity whose open dispute counts, by their public ids.
 * A party to the receipt filed it and the receipt comes from an established
 * submitter, or an operator filed it. Every other dispute is stored and shown,
 * and has its effect when an operator decides it: anybody with an account can
 * dispute a receipt about anybody, or submit one and dispute that. The status
 * does not tell them apart, because after seven days without a response a
 * dispute is under review by itself.
 *
 * Trust-bearing: when a lookup fails, disputed receipts must not count in full.
 */
export async function fetchDisputedReceiptIds(entityDbId: string): Promise<Set<string>> {
  const supabase = getServiceClient();
  const disputes = await rows(supabase
    .from('disputes')
    .select('receipt_id, filed_by_type')
    .eq('entity_id', entityDbId)
    .in('status', ['open', 'under_review'])
    .in('filed_by_type', [...BY_A_PARTY, BY_AN_OPERATOR]));

  const counting = new Set<string>();
  const byParty = new Set<string>();
  for (const dispute of disputes) {
    (dispute.filed_by_type === BY_AN_OPERATOR ? counting : byParty).add(dispute.receipt_id);
  }
  const disputed = [...byParty];
  for (let first = 0; first < disputed.length; first += IDS_PER_REQUEST) {
    const receipts = await rows(supabase
      .from('receipts')
      .select('receipt_id')
      .in('receipt_id', disputed.slice(first, first + IDS_PER_REQUEST))
      .eq('submitter_established', true));
    for (const receipt of receipts) counting.add(receipt.receipt_id);
  }
  return counting;
}
