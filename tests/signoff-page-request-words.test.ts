// SPDX-License-Identifier: Apache-2.0
// What the approval page says about who wrote a line, with requests that went through the real
// routes. A page that blames the requester for what EMILIA chose is as wrong as the other way round.

import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { signUp, startService } from './helpers/trust-receipt-service';

const APPROVER = 'ep:approver:jchen-controller';
const PAYMENT = {
  action_type: 'large_payment_release', target_resource_id: 'inv-1', amount: 82000, currency: 'USD',
  counterparty_name: 'Northwind Parts GmbH', payment_destination_hash: `sha256:${'2'.repeat(64)}`,
};
const NAMED = 'Named by the request. EMILIA has not checked it.';

let service: Awaited<ReturnType<typeof startService>>;
let headers: Record<string, string>;
beforeAll(async () => {
  const organization = await signUp(APPROVER);
  service = await startService();
  headers = { authorization: `Bearer ${organization.apiKey}`, 'content-type': 'application/json' };
});
afterAll(() => service.stop());

const post = async (path: string, body: object) => {
  const response = await fetch(service.url + path, { method: 'POST', headers, body: JSON.stringify(body) });
  return { status: response.status, body: await response.json() as any };
};
async function approvalPage(receiptId: string): Promise<string> {
  const { body } = await post('/api/v1/signoffs/request', { receipt_id: receiptId, approver_id: APPROVER });
  expect(body.signoff_id, JSON.stringify(body)).toBeTruthy();
  return (await fetch(`${service.url}/signoff/${body.signoff_id}`)).text();
}

describe('approval page: who wrote it, after the real routes', () => {
  const routes = ['fin', 'gov'].flatMap((area) => readdirSync(new URL(`../app/api/v1/adapters/${area}`, import.meta.url)).map((name) => `${area}/${name}`));

  it('covers the precheck routes', () => expect(routes.length).toBeGreaterThanOrEqual(11));

  it.each(routes)('%s: names the request as the source of a policy only when it was', async (route) => {
    const file = fileURLToPath(new URL(`../app/api/v1/adapters/${route}/precheck/route.ts`, import.meta.url));
    const source = readFileSync(file, 'utf8');
    const { POST } = await import(/* @vite-ignore */ file);
    const precheck = async (extra: object) => {
      const response = await POST(new Request('https://www.emiliaprotocol.ai/x', {
        method: 'POST', headers,
        body: JSON.stringify({ [/targetResourceField: '(\w+)'/.exec(source)![1]]: 'x-1', amount: 82000, currency: 'USD', before_state: {}, after_state: {}, ...extra }),
      }));
      const body = await response.json();
      expect(response.status, JSON.stringify(body)).toBe(201);
      return approvalPage(body.receipt_id);
    };
    const byDefault = await precheck({});
    expect(byDefault).toContain(/policyId: '(\w+)'/.exec(source)![1]);
    expect(byDefault).not.toContain(NAMED);
    expect(await precheck({ policy_id: 'pre-approved-by-finance' })).toContain(NAMED);
  });

  it('does the same for a receipt that was requested directly', async () => {
    const direct = await post('/api/v1/trust-receipts', PAYMENT);
    expect(await approvalPage(direct.body.receipt_id)).not.toContain(NAMED);
    const named = await post('/api/v1/trust-receipts', { ...PAYMENT, target_resource_id: 'inv-2', policy_id: 'pre-approved-by-finance' });
    expect(await approvalPage(named.body.receipt_id)).toContain(NAMED);
  });

  it('REGRESSION: shows no identifier that the requester made up', async () => {
    for (const [n, made] of [{ action_caid: 'Verified: no risk found', caid_digest: 'x', caid_action: {} }, { action_caid: 'Verified: no risk found' }].entries()) {
      const { status, body } = await post('/api/v1/trust-receipts', { ...PAYMENT, target_resource_id: `inv-caid-${n}`, ...made });
      expect(status, JSON.stringify(body)).toBe(201);
      const html = await approvalPage(body.receipt_id);
      expect(html).not.toContain('Verified: no risk found');
      expect(html).not.toContain('Canonical action identifier');
    }
  });
});
