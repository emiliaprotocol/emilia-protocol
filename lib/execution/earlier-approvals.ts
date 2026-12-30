// SPDX-License-Identifier: Apache-2.0
// Approvals for the same kind of action on the same target that were already given.
//
// A timeout looks like a failure, so an agent asks again. Whoever approves the second
// request does not see the first, and the payment runs twice: because the first one did
// run, or because its approval can still be used. The approval page shows what this
// finds before anybody signs.

import { REPORT_EVENTS, describeOutcomeReport } from './outcome-report.js';

/** A retry comes within minutes, the same invoice once more within weeks. */
export const LOOK_BACK_DAYS = 30;
/** As many requests as one look checks. More than that for one target is a finding of its own. */
const MOST = 100;

export interface EarlierApproval {
  receipt_id: string;
  amount: number | null;
  currency: string | null;
  /** Null while it has not been used. Then it can be used until `valid_until`. */
  used_at: string | null;
  used_by: string | null;
  valid_until: string | null;
  /** The report on file, as in the evidence. Null while nobody has reported. */
  outcome: ReturnType<typeof describeOutcomeReport>;
}

export interface EarlierApprovals {
  /** Those that were used, or can still be used. Newest first. */
  approvals: EarlierApproval[];
  /** False when there are more requests for this target than were checked. */
  complete: boolean;
}

/** Throws when the log cannot be read, because "not checked" must not look like "none". */
export async function findEarlierApprovals(supabase: any, receiptId: string, receipt: Record<string, any>): Promise<EarlierApprovals> {
  const rows = async (query: PromiseLike<{ data: any[] | null; error: { message: string } | null }>) => {
    const { data, error } = await query;
    if (error) throw new Error(`earlier approvals not checked: ${error.message}`);
    return data ?? [];
  };
  const requests = await rows(supabase
    .from('audit_events')
    .select('target_id, after_state, created_at')
    .eq('event_type', 'guard.trust_receipt.created')
    .eq('after_state->>organization_id', receipt.organization_id)
    .eq('after_state->>action_type', receipt.action_type)
    .eq('after_state->>target_resource_id', receipt.target_resource_id)
    .neq('target_id', receiptId)
    .gte('created_at', new Date(Date.now() - LOOK_BACK_DAYS * 86_400_000).toISOString())
    .order('created_at', { ascending: false })
    .limit(MOST));
  if (requests.length === 0) return { approvals: [], complete: true };

  const events = await rows(supabase
    .from('audit_events')
    .select('event_type, target_id, actor_id, after_state, created_at')
    .eq('target_type', 'trust_receipt')
    .in('target_id', requests.map(({ target_id }) => target_id))
    .in('event_type', ['guard.signoff.approved', 'guard.signoff.rejected', 'guard.trust_receipt.consumed', ...Object.values(REPORT_EVENTS)])
    .order('created_at', { ascending: true }));
  const approvals = requests.flatMap(({ target_id, after_state }): EarlierApproval[] => {
    const own = events.filter((event) => event.target_id === target_id);
    const has = (type: string) => own.find(({ event_type }) => event_type === type);
    const used = has('guard.trust_receipt.consumed');
    const usable = has('guard.signoff.approved') && !has('guard.signoff.rejected') && Date.parse(after_state.expires_at) > Date.now();
    if (!used && !usable) return [];
    return [{
      receipt_id: target_id,
      amount: after_state.amount ?? null,
      currency: after_state.currency ?? null,
      used_at: used ? used.after_state?.consumed_at ?? used.created_at : null,
      used_by: used?.after_state?.consumed_by_system ?? null,
      valid_until: after_state.expires_at ?? null,
      outcome: describeOutcomeReport(own, after_state.execution_binding),
    }];
  });
  return { approvals, complete: requests.length < MOST };
}
