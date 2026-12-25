// SPDX-License-Identifier: Apache-2.0
/** What Stripe tells us, with the database stood in for. What it then does is in clearing-postgres. */
import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const call = vi.fn();
vi.mock('../lib/clearing/service.js', () => ({ call: (...args: unknown[]) => call(...args) }));
const { billingEvent, payAt, signatureHolds } = await import('../lib/clearing/billing.js');

const SECRET = 'whsec_test';
const sign = (body: string, t = Math.floor(Date.now() / 1000), secret = SECRET) => `t=${t},v1=${crypto.createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')}`;
const send = (event: unknown, header?: string) => {
  const body = typeof event === 'string' ? event : JSON.stringify(event);
  return billingEvent(new Request('https://ep.test/api/v1/clearing/billing/events', { method: 'POST', body, headers: { 'stripe-signature': header ?? sign(body) } }));
};
const paid = (object: object) => ({ type: 'checkout.session.completed', data: { object: { id: 'cs_1', mode: 'subscription', payment_link: 'plink_1', subscription: 'sub_1', customer: 'cus_1', payment_status: 'paid', client_reference_id: 'acme_co_uk', ...object } } });

beforeEach(() => {
  process.env.EP_CLEARING_WEBHOOK_SECRET = SECRET;
  process.env.EP_CLEARING_PAYMENT_LINK = 'https://buy.stripe.com/test_abc';
  process.env.EP_CLEARING_PAYMENT_LINK_ID = 'plink_1';
  call.mockReset().mockResolvedValue({ member: true });
});
afterEach(() => { delete process.env.EP_CLEARING_WEBHOOK_SECRET; delete process.env.EP_CLEARING_PAYMENT_LINK; delete process.env.EP_CLEARING_PAYMENT_LINK_ID; });

describe('the business plan', () => {
  it('sends each company to the link with its web address on it, only when payments are switched on', () => {
    expect(payAt('acme.co.uk')).toBe('https://buy.stripe.com/test_abc?client_reference_id=acme_co_uk');
    expect(payAt(`${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(20)}.example`)).toBeNull();
    for (const name of ['EP_CLEARING_WEBHOOK_SECRET', 'EP_CLEARING_PAYMENT_LINK_ID']) {
      const set = process.env[name];
      delete process.env[name];
      expect(payAt('acme.co.uk')).toBeNull();
      process.env[name] = set;
    }
  });

  it('checks the signature over the exact body, within five minutes', () => {
    const now = Math.floor(Date.now() / 1000);
    expect(signatureHolds('{}', sign('{}'), SECRET)).toBe(true);
    expect(signatureHolds('{}', `${sign('{}', now, 'old')},v1=${sign('{}', now).split('v1=')[1]}`, SECRET)).toBe(true);
    for (const header of [null, '', 't=1,v1=00', sign('{} '), sign('{}', now - 301), sign('{}', now + 301), sign('{}', now, 'other'), `v1=${'0'.repeat(64)}`]) {
      expect(signatureHolds('{}', header, SECRET)).toBe(false);
    }
  });

  it('records a payment and a stop, and takes anything else without doing anything', async () => {
    expect((await send(paid({}))).status).toBe(200);
    expect(call).toHaveBeenLastCalledWith('clearing_paid', { p_subscription: 'sub_1', p_domain: 'acme.co.uk', p_customer: 'cus_1' });
    await send(paid({ subscription: 'sub_free', payment_status: 'no_payment_required' }));
    expect(call).toHaveBeenLastCalledWith('clearing_paid', expect.objectContaining({ p_subscription: 'sub_free' }));
    for (const [type, status, state] of [['customer.subscription.deleted', 'canceled', 'ended'], ['customer.subscription.updated', 'canceled', 'ended'],
      ['customer.subscription.updated', 'incomplete_expired', 'ended'], ['customer.subscription.updated', 'unpaid', 'paused'], ['customer.subscription.updated', 'paused', 'paused'], ['customer.subscription.updated', 'active', 'active']]) {
      await send({ type, created: 1700000000, data: { object: { id: 'sub_1', status } } });
      expect(call).toHaveBeenLastCalledWith('clearing_payment_state', { p_subscription: 'sub_1', p_state: state, p_at: 1700000000 });
    }
    call.mockClear();
    for (const event of [paid({ payment_status: 'unpaid' }), paid({ mode: 'payment' }), paid({ payment_link: 'plink_other' }), paid({ payment_link: null }), paid({ subscription: null }), paid({ client_reference_id: null }), paid({ client_reference_id: 'order77' }),
      { type: 'customer.subscription.updated', data: { object: { id: 'sub_1', status: 'past_due' } } }, { type: 'invoice.paid', data: { object: {} } }]) {
      expect((await send(event)).status).toBe(200);
    }
    expect(call).not.toHaveBeenCalled();
  });

  it('refuses what Stripe did not sign, and asks for it again when it could not be saved', async () => {
    expect((await send(paid({}), sign('other'))).status).toBe(400);
    expect((await send('not json')).status).toBe(400);
    expect(call).not.toHaveBeenCalled();
    call.mockRejectedValueOnce(new Error('database'));
    expect((await send(paid({}))).status).toBe(503);
    delete process.env.EP_CLEARING_WEBHOOK_SECRET;
    expect((await send(paid({}))).status).toBe(503);
  });
});
