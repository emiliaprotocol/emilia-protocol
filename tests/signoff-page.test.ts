// SPDX-License-Identifier: Apache-2.0
// The approval page, rendered from what the database API returns: the selected
// columns and nothing else. The page once checked a column it had not selected
// and answered "Signoff not found" for every signoff.

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { hashCanonicalAction } from '../lib/guard-policies.js';

let rows: Record<string, any>[] = [];
let broken = '';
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
        neq(path: string, value: unknown) { found = found.filter((row) => field(row, path) !== value); return query; },
        gte(path: string, value: string) { found = found.filter((row) => field(row, path) >= value); return query; },
        order(path: string, { ascending }: { ascending: boolean }) {
          found = [...found].sort((a, b) => String(field(a, path)).localeCompare(String(field(b, path))) * (ascending ? 1 : -1));
          return query;
        },
        in(path: string, values: unknown[]) { found = found.filter((row) => values.includes(field(row, path))); return query; },
        limit(most: number) { found = found.slice(0, most); return query; },
        upsert: async () => ({ error: null }),
        then(done: any, failed: any) {
          const data = found.map((row) => Object.fromEntries(columns.map((column) => [column, row[column]])));
          const error = broken && columns.join() === broken ? { message: 'canceling statement due to statement timeout' } : null;
          return Promise.resolve({ data: error ? null : data, error }).then(done, failed);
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

async function pageForRequestBy(actor: string, earlier: Record<string, any>[] = []): Promise<string> {
  const receipt = { target_type: 'trust_receipt', target_id: 'tr_1', created_at: new Date().toISOString() };
  rows = [
    ...earlier,
    { ...receipt, event_type: 'guard.trust_receipt.created', actor_id: 'agent-1',
      after_state: { organization_id: 'org-1', target_resource_id: 'wire/1', action_type: action.action_type, action_hash: actionHash, canonical_action: action, required_assurance: 'A' } },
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

describe('an earlier approval for the same thing', () => {
  const HOUR = 3_600_000;
  const ago = (hours: number) => new Date(Date.now() - hours * HOUR).toISOString();
  let count = 0;
  /** An approval that was used, with what was reported about it. */
  function used(report: Record<string, any> | null, { hours = 2, ...request }: Record<string, any> = {}) {
    count += 1;
    const receipt = { target_type: 'trust_receipt', target_id: `tr_earlier_${count}`, actor_id: 'agent-1' };
    return [
      { ...receipt, event_type: 'guard.trust_receipt.created', created_at: ago(hours),
        after_state: { organization_id: 'org-1', action_type: action.action_type, target_resource_id: 'wire/1', amount: 82000, currency: 'USD', expires_at: ago(hours - 24), ...request } },
      { ...receipt, event_type: 'guard.signoff.approved', created_at: ago(hours), after_state: {} },
      { ...receipt, event_type: 'guard.trust_receipt.consumed', created_at: ago(hours), after_state: { consumed_at: ago(hours), consumed_by_system: 'billing' } },
      ...(report ? [{ ...receipt, event_type: `guard.trust_receipt.${report.receipt_status}`, created_at: ago(hours), after_state: report }] : []),
    ];
  }
  const requestOf = (rows: Record<string, any>[]) => rows.slice(0, 1);
  const approvalOf = (rows: Record<string, any>[]) => rows.slice(0, 2);
  const WARNING = 'An approval for this was already used';
  const OPEN = 'and it is not known whether it ran';

  it.each([
    ['nobody reported', null, 'Nobody has reported whether it ran.', true],
    ['the outcome is unknown', { receipt_status: 'indeterminate' }, 'It may have run. Whoever carried it out does not know.', true],
    ['it was done', { receipt_status: 'executed' }, 'It was reported as done.', false],
    ['something else ran', { receipt_status: 'execution_drift' }, 'Something else ran than was approved', false],
    ['nothing ran', { receipt_status: 'not_executed' }, 'It was reported that nothing ran.', false],
  ])('is shown before anyone signs when %s', async (_case, report, text, open) => {
    const page = await pageForRequestBy('agent-1', used(report));
    expect(page).toContain(WARNING);
    expect(page).toContain(`Used ${ago(2).slice(0, 13).replace('T', ' ')}:`);
    expect(page).toContain('UTC by billing. USD 82000. ');
    expect(page).toContain(text);
    expect(page.includes(OPEN)).toBe(open);
    expect(page.includes('your signature lets it run a second time')).toBe(open);
  });

  it('is shown when it can still be used', async () => {
    const page = await pageForRequestBy('agent-1', approvalOf(used(null)));
    expect(page).toContain('There is another approval for this that can still be used.');
    expect(page).toContain(`USD 82000. Approved and not used yet. It can be used until ${ago(-22).slice(0, 13).replace('T', ' ')}:`);
    expect(page).toContain('If you sign, both can be used.');
  });

  it('is not mentioned when there is none', async () => {
    expect(await pageForRequestBy('agent-1')).not.toContain('Earlier approvals');
  });

  it.each([
    ['that nobody gave', () => requestOf(used(null))],
    ['that expired unused', () => approvalOf(used(null, { expires_at: ago(1) }))],
    ['that somebody else then refused', () => {
      const rows = approvalOf(used(null));
      return [...rows, { ...rows[1], event_type: 'guard.signoff.rejected' }];
    }],
    ['of another organization', () => used(null, { organization_id: 'org-2' })],
    ['for another target', () => used(null, { target_resource_id: 'wire/2' })],
    ['for another kind of action', () => used(null, { action_type: 'vendor_bank_account_change' })],
    ['from long ago', () => used(null, { hours: 31 * 24 })],
  ])('is not mentioned for an approval %s', async (_case, earlier) => {
    expect(await pageForRequestBy('agent-1', earlier())).not.toContain('Earlier approvals');
  });

  it('counts as open when one of several is open', async () => {
    const page = await pageForRequestBy('agent-1', [...used({ receipt_status: 'executed' }, { hours: 3 }), ...used(null, { hours: 1 })]);
    expect(page).toContain(OPEN);
    expect(page.indexOf('Nobody has reported')).toBeLessThan(page.indexOf('It was reported as done'));
  });

  it('says so when there are more requests than it could check, or when it could not check at all', async () => {
    const flood = Array.from({ length: 100 }, () => requestOf(used(null))).flat();
    expect(await pageForRequestBy('agent-1', flood)).toContain('There are more requests for this target than could be checked.');

    broken = 'target_id,after_state,created_at';
    const page = await pageForRequestBy('agent-1', used(null));
    broken = '';
    expect(page).toContain('It could not be checked whether this was approved before.');
    expect(page).toContain('wire/1'); // The page works all the same.
  });
});
