// SPDX-License-Identifier: Apache-2.0
import { TrustEvaluationError } from '@/lib/errors';
import { getServiceClient } from '@/lib/supabase';

/**
 * The receipts about an entity that are under an active dispute, by their public
 * ids. Each counts at a reduced weight (DISPUTE_DAMPENING_FACTOR in
 * lib/scoring-v2.ts). Trust-bearing: when this lookup fails, disputed receipts
 * must not count in full.
 */
export async function fetchDisputedReceiptIds(entityDbId: string): Promise<Set<string>> {
  const { data, error } = await getServiceClient()
    .from('disputes')
    .select('receipt_id')
    .eq('entity_id', entityDbId)
    .in('status', ['open', 'under_review', 'adjudicating']);
  if (error) {
    throw new TrustEvaluationError(
      `Dispute lookup failed: ${error.message}`, { code: 'DISPUTE_LOOKUP_FAILED', cause: error });
  }
  return new Set((data || []).map((dispute: any) => dispute.receipt_id));
}
