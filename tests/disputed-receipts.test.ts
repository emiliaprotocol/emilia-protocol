// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from 'vitest';

type Answer = { data: unknown[] | null; error: { message: string } | null };
const database = vi.hoisted(() => ({ answers: {} as Record<string, Answer>, asked: [] as unknown[][] }));
vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => ({
    from: (table: string) => {
      const request: unknown[] = [table];
      database.asked.push(request);
      const query = {
        select: (columns: string) => { request.push(columns); return query; },
        eq: (...filter: unknown[]) => { request.push(filter); return query; },
        in: (...filter: unknown[]) => { request.push(filter); return query; },
        then: (resolve: (answer: Answer) => unknown) => Promise.resolve(database.answers[table]).then(resolve),
      };
      return query;
    },
  }),
}));

import { fetchDisputedReceiptIds } from '../lib/disputed-receipts.js';

const none: Answer = { data: [], error: null };
const failed: Answer = { data: null, error: { message: 'connection lost' } };
const ids = (count: number) => Array.from({ length: count }, (_, n) => ({ receipt_id: `ep_rcpt_${n}` }));

beforeEach(() => Object.assign(database, { answers: { disputes: none, receipts: none }, asked: [] }));

describe('fetchDisputedReceiptIds', () => {
  it('asks for the open disputes of a party, and which of their receipts count', async () => {
    database.answers.disputes = { data: ids(2), error: null };
    database.answers.receipts = { data: ids(1), error: null };

    expect(await fetchDisputedReceiptIds('internal-id')).toEqual(new Set(['ep_rcpt_0']));
    expect(database.asked).toEqual([
      ['disputes', 'receipt_id, filed_by_type', ['entity_id', 'internal-id'], ['status', ['open', 'under_review']],
        ['filed_by_type', ['affected_entity', 'receipt_subject', 'human_operator']]],
      ['receipts', 'receipt_id', ['receipt_id', ['ep_rcpt_0', 'ep_rcpt_1']], ['submitter_established', true]],
    ]);
  });

  it('asks for no receipt when no party has an open dispute', async () => {
    expect(await fetchDisputedReceiptIds('internal-id')).toEqual(new Set());
    expect(database.asked).toHaveLength(1);
  });

  it('counts the dispute of an operator whoever submitted the receipt', async () => {
    database.answers.disputes = { data: [{ receipt_id: 'ep_rcpt_9', filed_by_type: 'human_operator' }], error: null };

    expect(await fetchDisputedReceiptIds('internal-id')).toEqual(new Set(['ep_rcpt_9']));
    expect(database.asked).toHaveLength(1);
  });

  it('asks for many receipts in parts', async () => {
    database.answers.disputes = { data: ids(250), error: null };
    database.answers.receipts = { data: ids(250), error: null };

    expect((await fetchDisputedReceiptIds('internal-id')).size).toBe(250);
    expect(database.asked.slice(1).map((request) => (request[2] as [string, string[]])[1].length)).toEqual([100, 100, 50]);
  });

  it.each(['disputes', 'receipts'])('does not count disputed receipts in full when the %s cannot be read', async (table) => {
    database.answers.disputes = { data: ids(1), error: null };
    database.answers[table] = failed;

    await expect(fetchDisputedReceiptIds('internal-id')).rejects.toMatchObject({
      name: 'TrustEvaluationError', code: 'DISPUTES_LOOKUP_FAILED', status: 503,
    });
  });
});
