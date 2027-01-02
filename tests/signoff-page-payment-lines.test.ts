// SPDX-License-Identifier: Apache-2.0
// The approval page has to say who is paid and where the money goes, in clear
// labelled lines, and nothing a requester typed may act on the text around it.
// These tests render the real page over a stand-in for the event table.

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';

const mocks = vi.hoisted(() => ({ rows: [] as any[] }));

vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => ({
    from: (table: string) => {
      const filters: Array<(row: any) => boolean> = [];
      const query: any = {
        select: () => query,
        limit: () => query,
        eq: (column: string, value: unknown) => {
          const [parent, child] = column.split('->>');
          filters.push((row) => (child ? row[parent]?.[child] : row[parent]) === value);
          return query;
        },
        in: (column: string, values: unknown[]) => { filters.push((row) => values.includes(row[column])); return query; },
        is: (column: string, value: unknown) => { filters.push((row) => (row[column] ?? null) === value); return query; },
        upsert: async () => ({ error: null }),
        then: (done: any) => Promise.resolve({
          data: table === 'audit_events' ? mocks.rows.filter((row) => filters.every((matches) => matches(row))) : [],
          error: null,
        }).then(done),
      };
      return query;
    },
  }),
}));

const { default: SignoffPage } = await import('../app/signoff/[signoffId]/page.tsx');
const { renderAction } = await import('../lib/wysiwys/render.js');
const { paymentLines, NOT_STATED } = await import('../lib/wysiwys/payment-lines.js');

const RLO = '\u202E'; // RIGHT-TO-LEFT OVERRIDE
const ZWSP = '\u200B'; // ZERO WIDTH SPACE
const DESTINATION = `sha256:${'2'.repeat(64)}`;
const SIGNOFF_ID = `sig_${'b'.repeat(32)}`;
// One fixed time, so that two pages differ only in what the test changes.
const EXPIRES_AT = new Date(Date.now() + 3_600_000).toISOString();
const PAYMENT = Object.freeze({
  organization_id: 'org_1',
  actor_id: 'agent_1',
  action_type: 'large_payment_release',
  target_resource_id: 'invoice-1842',
  policy_id: 'policy_default_large_payment_release',
  amount: 82000,
  currency: 'USD',
  requested_at: '2026-12-01T09:00:00.000Z',
  counterparty_name: 'Northwind Parts GmbH',
  counterparty_country: 'DE',
  payment_destination_hash: DESTINATION,
});

/** The labelled lines of the rendered page, in reading order. */
async function pageLines(action: Record<string, unknown>, created: object = {}): Promise<{ html: string; lines: Array<[string, string]> }> {
  const target_id = `tr_${'a'.repeat(32)}`;
  mocks.rows = [
    {
      event_type: 'guard.trust_receipt.created', target_type: 'trust_receipt', target_id, actor_id: 'agent_1',
      after_state: { action_type: action.action_type, action_hash: 'c'.repeat(64), required_assurance: 'A', canonical_action: action, ...created },
    },
    {
      event_type: 'guard.signoff.requested', target_type: 'trust_receipt', target_id, actor_id: 'agent_1',
      after_state: { signoff_id: SIGNOFF_ID, approver_id: 'jane@org-1.example', expires_at: EXPIRES_AT },
    },
  ];
  const html = renderToStaticMarkup(await SignoffPage({ params: Promise.resolve({ signoffId: SIGNOFF_ID }) }));
  const text = (value: string) => value.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  const lines = [...html.matchAll(/<span style="color:#8A857C;font-size:13px">([^<]*)<\/span>(?:<span data-origin="request"[^>]*>[^<]*<\/span>)?<span[^>]*>([^<]*)<\/span>/g)]
    .map((match): [string, string] => [text(match[1]), text(match[2])]);
  return { html, lines };
}

beforeEach(() => { mocks.rows = []; });

describe('approval page: payee and destination', () => {
  it('prints them as labelled lines directly after amount and currency', async () => {
    const { lines } = await pageLines(PAYMENT);
    const labels = lines.map(([label]) => label);
    const amount = labels.indexOf('Amount');
    expect(labels.slice(amount, amount + 5)).toEqual(['Amount', 'Currency', 'Payee', 'Payee country', 'Destination fingerprint']);
    expect(Object.fromEntries(lines)).toMatchObject({
      Payee: 'Northwind Parts GmbH', 'Payee country': 'DE', 'Destination fingerprint': DESTINATION,
    });
  });

  it('gives two payments to different parties different labelled lines', async () => {
    const first = (await pageLines(PAYMENT)).lines.filter(([label]) => !/hash/i.test(label));
    const second = (await pageLines({ ...PAYMENT, counterparty_name: 'Totally Different Payee LLC' })).lines.filter(([label]) => !/hash/i.test(label));
    expect(second).not.toEqual(first);
  });

  it('says so when a payment names no payee or destination', async () => {
    const { counterparty_name: _name, counterparty_country: _country, payment_destination_hash: _hash, ...bare } = PAYMENT;
    expect(Object.fromEntries((await pageLines(bare)).lines)).toMatchObject({ Payee: NOT_STATED, Destination: NOT_STATED });
  });

  it('adds no payment lines to an action that moves no money', async () => {
    const { organization_id, actor_id, policy_id, requested_at } = PAYMENT;
    const { lines } = await pageLines({
      organization_id, actor_id, policy_id, requested_at, action_type: 'caseworker_override', target_resource_id: 'case-17',
    });
    expect(lines.map(([label]) => label)).toContain('Target');
    expect(lines.map(([label]) => label)).not.toContain('Payee');
    expect(lines.map(([label]) => label)).not.toContain('Destination');
  });

  it('labels every destination field, and shows two different names for the payee', () => {
    const lines = paymentLines({
      action_type: 'vendor_bank_account_change', payee_name: 'Acme', beneficiary_name: 'ACME Ltd', bank_account: '****4021', iban: 'DE00',
      routing_number: '021000021', swift_bic: 'ACMEDEFF', payment_address: 'PO Box 1', destination_hash: 'd', bank_account_hash: 'b', routing_number_hash: 'r',
    });
    expect(lines[0]).toEqual({ label: 'Payee', value: 'Acme · ACME Ltd' });
    expect(lines.slice(1).map((line) => line.value)).toEqual(['****4021', 'DE00', '021000021', 'ACMEDEFF', 'PO Box 1', 'd', 'b', 'r']);
    expect(new Set(lines.map((line) => line.label)).size).toBe(lines.length);
  });
});

describe('approval page: text that would act on its surroundings', () => {
  it('shows hidden characters instead of applying them, for actions requested before they were refused', async () => {
    const { html, lines } = await pageLines({
      ...PAYMENT, counterparty_name: `Acme ${RLO}proC`, target_resource_id: `inv${ZWSP}1842`, display_summary: `Pay ${RLO}emcA`,
    });
    expect(html).not.toMatch(/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2060\uFEFF]/);
    expect(Object.fromEntries(lines)).toMatchObject({ Payee: 'Acme <U+202E>proC', Target: 'inv<U+200B>1842' });
    expect(html).toContain('Pay &lt;U+202E&gt;emcA');
  });

  it('leaves names in any script as they are', async () => {
    for (const name of ['Société Générale', 'شركة النور', 'חברת אור', '北京科技有限公司', "O'Neill & Søn"]) {
      expect(Object.fromEntries((await pageLines({ ...PAYMENT, counterparty_name: name })).lines).Payee.replace(/&#x27;/g, "'")).toBe(name);
    }
  });
});

// An agent that wants a yes can write its own reassurance, or leave a warning out. The page shows
// those words, because the signature covers them, but never as if EMILIA had found them.
describe('approval page: words that came with the request', () => {
  const RISK_NOTE = 'This line holds only what the request sent. EMILIA has not checked it, and an empty line does not mean that there is no risk.';
  const notes = (html: string) => [...html.matchAll(/<span data-origin="request"[^>]*>([^<]*)<\/span>/g)].map((match) => match[1]);

  it('says that nobody checked the risk line that the requester wrote', async () => {
    const { html, lines } = await pageLines({ ...PAYMENT, risk_flags: ['none found', 'cleared by finance'] });
    expect(Object.fromEntries(lines)['Risk signals']).toBe('none found · cleared by finance');
    expect(notes(html)).toEqual([RISK_NOTE]);
  });

  it('does not let a missing risk line pass for a clean one', async () => {
    for (const [nothing, line] of [[{}, '∅'], [{ risk_flags: [] }, '∅'], [{ risk_flags: null }, '∅'], [{ risk_flags: [''] }, '']] as const) {
      const { html, lines } = await pageLines({ ...PAYMENT, ...nothing });
      expect(Object.fromEntries(lines)['Risk signals']).toBe(line);
      expect(notes(html)).toEqual([RISK_NOTE]);
    }
  });

  it('says so before the words, however many there are', async () => {
    const { html } = await pageLines({ ...PAYMENT, risk_flags: ['EMILIA risk engine: 0 findings', ...Array.from({ length: 200 }, (_, n) => `check ${n} passed`)] });
    expect(html.indexOf(RISK_NOTE)).toBeGreaterThan(0);
    expect(html.indexOf(RISK_NOTE)).toBeLessThan(html.indexOf('EMILIA risk engine'));
  });

  it('marks a policy when the request named it, whatever it is called', async () => {
    for (const policy_id of ['pre-approved-by-finance', PAYMENT.policy_id]) {
      const { html, lines } = await pageLines({ ...PAYMENT, policy_id }, { policy_from_request: true });
      expect(Object.fromEntries(lines).Policy).toBe(policy_id);
      expect(notes(html)[0]).toBe('Named by the request. EMILIA has not checked it.');
      for (const created of [{}, { policy_from_request: false }]) expect(notes((await pageLines({ ...PAYMENT, policy_id }, created)).html)).toHaveLength(1);
    }
  });

  it('says of all details that nobody checked them, at the top and above the complete action', async () => {
    const { html } = await pageLines(PAYMENT);
    const [top, box] = [html.indexOf('not whether its details are true'), html.indexOf('EMILIA has not checked that what the request states is true.')];
    expect(top).toBeGreaterThan(0);
    expect(top).toBeLessThan(html.indexOf('>Target<'));
    expect(box).toBeGreaterThan(top);
    expect(box).toBeLessThan(html.indexOf('<pre'));
  });

  it('changes nothing that is signed', async () => {
    const action = { ...PAYMENT, risk_flags: ['none found'], policy_id: 'pre-approved-by-finance', display_summary: 'Safe.' };
    const { lines } = await pageLines(action);
    const signed = renderAction(action);
    const labels = new Set(signed.lines.map((line) => line.label));
    expect(lines.filter(([label]) => labels.has(label))).toEqual(signed.lines.map((line) => [line.label, line.value]));
    expect(Object.fromEntries(lines)['Display hash']).toBe(signed.display_hash);
  });
});

describe('the signed rendering is unchanged', () => {
  it('keeps the lines and display_hash an approval requested before this change was given', () => {
    // Computed with the code before the payment lines existed. If this value
    // moves, approvals already requested or signed can no longer be re-derived.
    const rendered = renderAction(PAYMENT);
    expect(rendered.render_profile).toBe('EP-WYSIWYS-RENDER-v1');
    expect(rendered.lines.map((line) => line.label)).toEqual([
      'Action', 'Target', 'Organization', 'Initiator', 'Policy', 'Amount', 'Currency', 'Requested', 'Risk signals',
    ]);
    expect(rendered.display_hash).toBe('sha256:66ad4e5f8c3bdd04d1717dbd2bce9dd17346bf113d3aae562cd725e89efedcfb');
  });

  it('puts exactly that rendering in front of the approver', async () => {
    const { lines } = await pageLines(PAYMENT);
    const signed = renderAction(PAYMENT);
    const labels = new Set(signed.lines.map((line) => line.label));
    expect(lines.filter(([label]) => labels.has(label))).toEqual(signed.lines.map((line) => [line.label, line.value]));
    expect(Object.fromEntries(lines)['Display hash']).toBe(signed.display_hash);
  });
});
