// SPDX-License-Identifier: Apache-2.0
/**
 * The business plan is paid for through a Stripe Payment Link. We make no call
 * to Stripe: it tells us by a signed webhook, and we keep the subscription
 * beside the web address. A payment for a company that has not joined is kept
 * and counts once it joins. It takes all three settings, or payments are off.
 */
import crypto from 'node:crypto';
import { getClearingPaymentLink, getClearingPaymentLinkId, getClearingWebhookSecret } from '../env.js';
import { epProblem } from '../errors.js';
import { readLimitedText } from '../http/body-limit.js';
import { logger } from '../logger.js';
import { normalizeDomain } from '../standing/domain-name.js';
import { call } from './service.js';

const TOLERANCE_SECONDS = 300;

/** Where this company pays. The reference says who paid: the web address with "_" for every dot. */
export function payAt(company: string): string | null {
  const link = getClearingPaymentLink();
  const reference = company.replaceAll('.', '_');
  if (!link || !getClearingPaymentLinkId() || !getClearingWebhookSecret() || reference.length > 200) return null;
  try {
    const url = new URL(link);
    url.searchParams.set('client_reference_id', reference);
    return url.protocol === 'https:' ? url.href : null;
  } catch { return null; }
}

export function signatureHolds(body: string, header: string | null, secret: string, now = Date.now): boolean {
  const pairs = (header ?? '').split(',').map((pair) => pair.trim().split('='));
  const time = pairs.find(([name]) => name === 't')?.[1];
  if (!time || !/^\d{1,11}$/.test(time) || Math.abs(now() / 1000 - Number(time)) > TOLERANCE_SECONDS) return false;
  const expected = crypto.createHmac('sha256', secret).update(`${time}.${body}`, 'utf8').digest();
  return pairs.some(([name, value]) => name === 'v1' && /^[0-9a-f]{64}$/.test(value ?? '') && crypto.timingSafeEqual(Buffer.from(value, 'hex'), expected));
}

const id = (value: unknown): string | null => (typeof value === 'string' && value.length > 0 && value.length <= 255 ? value : null);
const STATES: Readonly<Record<string, 'ended' | 'paused' | 'active'>> = Object.freeze({ canceled: 'ended', incomplete_expired: 'ended', unpaid: 'paused', paused: 'paused', active: 'active', trialing: 'active' });

async function apply(event: any, linkId: string): Promise<void> {
  const object = event?.data?.object ?? {};
  if (event?.type === 'checkout.session.completed' || event?.type === 'checkout.session.async_payment_succeeded') {
    const company = typeof object.client_reference_id === 'string' ? normalizeDomain(object.client_reference_id.replaceAll('_', '.')) : null;
    const paidFor = id(object.subscription);
    // Only a subscription bought through our own link. The same account may sell other things.
    if (object.mode !== 'subscription' || object.payment_link !== linkId) return;
    if (!['paid', 'no_payment_required'].includes(object.payment_status) || !paidFor) return;
    if (!company) { logger.warn('[clearing] a payment names no web address:', paidFor); return; }
    const { member } = await call('clearing_paid', { p_subscription: paidFor, p_domain: company, p_customer: id(object.customer) });
    if (!member) logger.warn('[clearing] paid before joining, kept until it joins:', company);
    return;
  }
  const subscription = id(object.id);
  const state = event?.type === 'customer.subscription.deleted' ? 'ended'
    : event?.type === 'customer.subscription.updated' && Object.hasOwn(STATES, object.status) ? STATES[object.status] : null;
  const at = Number.isSafeInteger(event?.created) && event.created >= 0 ? event.created as number : 0;
  if (subscription && state) await call('clearing_payment_state', { p_subscription: subscription, p_state: state, p_at: at });
}

export async function billingEvent(request: Request): Promise<Response> {
  const [secret, linkId] = [getClearingWebhookSecret(), getClearingPaymentLinkId()];
  if (!secret || !linkId || !getClearingPaymentLink()) return epProblem(503, 'temporarily_unavailable', 'Payments are not switched on.');
  const read = await readLimitedText(request, 256 * 1024);
  if (!read.ok) return epProblem(read.status, read.code, read.detail);
  if (!signatureHolds(read.text, request.headers.get('stripe-signature'), secret)) return epProblem(400, 'invalid_signature', 'The signature does not hold.');
  try {
    await apply(JSON.parse(read.text), linkId);
  } catch (error) {
    if (error instanceof SyntaxError) return epProblem(400, 'invalid_json', 'Body must be valid JSON.');
    logger.error('[clearing] payment event failed:', (error as Error)?.message);
    return epProblem(503, 'temporarily_unavailable', 'Send this again later.'); // Stripe does.
  }
  return Response.json({ received: true });
}
