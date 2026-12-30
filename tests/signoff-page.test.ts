// SPDX-License-Identifier: Apache-2.0
// The approval page, rendered from what the database API returns: the selected
// columns and nothing else. The page once checked a column it had not selected
// and answered "Signoff not found" for every signoff.

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { hashCanonicalAction } from '../lib/guard-policies.js';

let rows: Record<string, any>[] = [];
const field = (row: Record<string, any>, path: string) => {
  const [column, key] = path.split('->>');
  return key ? row[column]?.[key] : row[column];
};

vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => ({
    from(table: string) {
      let found = table === 'audit_events' ? rows : [];
      let columns: string[] = [];
      const query: any = {
        select(list: string) { columns = list.split(', '); return query; },
        eq(path: string, value: unknown) { found = found.filter((row) => field(row, path) === value); return query; },
        in(path: string, values: unknown[]) { found = found.filter((row) => values.includes(field(row, path))); return query; },
        limit() { return query; },
        upsert: async () => ({ error: null }),
        then(done: any, failed: any) {
          const data = found.map((row) => Object.fromEntries(columns.map((column) => [column, row[column]])));
          return Promise.resolve({ data, error: null }).then(done, failed);
        },
      };
      return query;
    },
  }),
}));

const { default: SignoffPage } = await import('../app/signoff/[signoffId]/page.js');

const signoffId = `sig_${'a'.repeat(32)}`;
const action = {
  organization_id: 'org-1', actor_id: 'agent-1', action_type: 'large_payment_release',
  target_resource_id: 'wire/1', amount: 82000, currency: 'USD',
};
const actionHash = hashCanonicalAction(action);

async function pageForRequestBy(actor: string): Promise<string> {
  const receipt = { target_type: 'trust_receipt', target_id: 'tr_1' };
  rows = [
    { ...receipt, event_type: 'guard.trust_receipt.created', actor_id: 'agent-1',
      after_state: { action_type: action.action_type, action_hash: actionHash, canonical_action: action, required_assurance: 'A' } },
    { ...receipt, event_type: 'guard.signoff.requested', actor_id: actor,
      after_state: { signoff_id: signoffId, approver_id: 'ep:approver:controller', expires_at: '2999-01-01T00:00:00.000Z' } },
  ];
  return renderToStaticMarkup(await SignoffPage({ params: Promise.resolve({ signoffId }) }));
}

describe('the approval page', () => {
  it('shows a pending signoff: its action, its approver and the phrase to type', async () => {
    const page = await pageForRequestBy('agent-1');

    expect(page).toContain('wire/1');
    expect(page).toContain('ep:approver:controller');
    expect(page).toContain(`AUTHORIZE LARGE PAYMENT RELEASE ${actionHash.slice(-8).toUpperCase()}`);
  });

  it('refuses a signoff that somebody other than the receipt creator requested', async () => {
    const page = await pageForRequestBy('somebody-else');

    expect(page).toContain('No valid pending signoff matches this link.');
    expect(page).not.toContain('ep:approver:controller');
  });
});
