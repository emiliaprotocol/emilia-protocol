// SPDX-License-Identifier: Apache-2.0
// The approval page, rendered from what the database API returns: the selected
// columns and nothing else. The page once checked a column it had not selected
// and answered "Signoff not found" for every signoff.

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { hashCanonicalAction } from '../lib/guard-policies.js';

let rows: Record<string, any>[] = [];
/** The approver's passkeys, and whether they can be read. */
let credentials: Record<string, any>[] = [];
let unreadable = false;
const field = (row: Record<string, any>, path: string) => {
  const [column, key] = path.split('->>');
  return key ? row[column]?.[key] : row[column];
};

vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => ({
    from(table: string) {
      let found = table === 'audit_events' ? rows : table === 'approver_credentials' ? credentials : [];
      let columns: string[] = [];
      const query: any = {
        select(list: string) { columns = list.split(', '); return query; },
        eq(path: string, value: unknown) { found = found.filter((row) => field(row, path) === value); return query; },
        in(path: string, values: unknown[]) { found = found.filter((row) => values.includes(field(row, path))); return query; },
        is(path: string, value: unknown) { found = found.filter((row) => (field(row, path) ?? null) === value); return query; },
        limit() { return query; },
        upsert: async () => ({ error: null }),
        then(done: any, failed: any) {
          if (unreadable && table === 'approver_credentials') return Promise.resolve({ data: null, error: { message: 'unavailable' } }).then(done, failed);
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

  it('shows a passkey that was enrolled in the approver\'s name and does not count yet', async () => {
    const mine = { organization_id: 'org-1', approver_id: 'ep:approver:controller', key_class: 'A', enrollment_basis: 'operator_attested', revoked_at: null, valid_to: null, public_key_cose: 'k', sign_count: 0, transports: null };
    const later = '2999-01-01T12:00:00.000Z';
    credentials = [
      { ...mine, credential_id: 'works', valid_from: '2026-01-01T00:00:00.000Z', created_at: '2026-01-01T00:00:00.000Z' },
      { ...mine, credential_id: 'waits', valid_from: later, created_at: '2026-12-30T12:00:00.000Z', attested_by: 'agent-1' },
      { ...mine, credential_id: 'taken-away', valid_from: later, revoked_at: '2026-12-30T07:00:00.000Z' },
      { ...mine, credential_id: 'elsewhere', organization_id: 'org-2', valid_from: later },
      { ...mine, credential_id: 'somebody-else', approver_id: 'ep:approver:other', valid_from: later },
    ];
    try {
      const page = await pageForRequestBy('agent-1');
      expect(page).toContain('A new passkey was set up in your name');
      expect(page.match(/Take it away with my passkey/g)).toHaveLength(1);
      expect(page).toContain('On December 30, 2026');
      expect(page).toContain('January 1, 2999');
      // Nothing to show for somebody whose passkeys all count.
      credentials = credentials.filter((row) => row.credential_id !== 'waits');
      expect(await pageForRequestBy('agent-1')).not.toContain('set up in your name');
    } finally { credentials = []; }
  });

  it('says so when it could not look for such passkeys, and still shows the signoff', async () => {
    unreadable = true;
    try {
      const page = await pageForRequestBy('agent-1');
      expect(page).toContain('We could not check just now whether a new passkey was set up in your name');
      expect(page).toContain('ep:approver:controller');
      expect(page).not.toContain('Take it away');
    } finally { unreadable = false; }
  });

  it('refuses a signoff that somebody other than the receipt creator requested', async () => {
    const page = await pageForRequestBy('somebody-else');

    expect(page).toContain('No valid pending signoff matches this link.');
    expect(page).not.toContain('ep:approver:controller');
  });
});
