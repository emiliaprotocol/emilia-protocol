// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from 'vitest';

const answer = vi.hoisted(() => ({ data: null as any, error: null as any, asked: [] as unknown[] }));
vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => {
    const query = {
      select: (columns: string) => { answer.asked.push(columns); return query; },
      eq: (...filter: unknown[]) => { answer.asked.push(filter); return query; },
      in: async (...filter: unknown[]) => { answer.asked.push(filter); return answer; },
    };
    return { from: (table: string) => { answer.asked.push(table); return query; } };
  },
}));

import { fetchDisputedReceiptIds } from '../lib/disputed-receipts.js';

beforeEach(() => Object.assign(answer, { data: null, error: null, asked: [] }));

describe('fetchDisputedReceiptIds', () => {
  it('returns the public ids of the receipts under an active dispute', async () => {
    answer.data = [{ receipt_id: 'ep_rcpt_1' }, { receipt_id: 'ep_rcpt_2' }];

    expect(await fetchDisputedReceiptIds('internal-id')).toEqual(new Set(['ep_rcpt_1', 'ep_rcpt_2']));
    expect(answer.asked).toEqual([
      'disputes', 'receipt_id', ['entity_id', 'internal-id'], ['status', ['open', 'under_review', 'adjudicating']],
    ]);
  });

  it('does not count disputed receipts in full when the lookup fails', async () => {
    answer.error = { message: 'connection lost' };

    await expect(fetchDisputedReceiptIds('internal-id')).rejects.toMatchObject({
      name: 'TrustEvaluationError', code: 'DISPUTE_LOOKUP_FAILED',
    });
  });
});
