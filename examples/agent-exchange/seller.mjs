// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
/**
 * The receiving company: an order desk that takes orders from other companies'
 * agents. It keeps its own customer keys, prices and order book, and asks the
 * exchange once before it writes an order.
 */
import { clearInstruction, reportOutcome, within } from '../../lib/exchange/instruction.js';

/** Twice as long as a clearing lasts, so that nothing here can still be about to act on it. */
const SURELY_OVER_MS = 10 * 60 * 1000;

/**
 * @param {object} desk
 * @param {string} desk.exchange  from your company page, like `key`
 * @param {object} desk.key       the exchange's public key
 * @param {string} desk.systemKey
 * @param {string} desk.me        your own web domain
 * @param {Map<string, string>} desk.customers  your customer's key for your API -> their web domain
 * @param {Map<string, string>} [desk.acceptedAccounts]  web domain -> the new account, once your staff asked that customer another way
 * @param {(from: string, account: string) => void} [desk.accountChanged]  tells your staff that a customer's domain is now held by another account
 * @param {(details: any) => { amount: string, currency: string }} desk.price  what you will charge for these details
 * @param {{ findByClearing(id: string): Promise<any>, write(order: any): Promise<any>, unreported(): Promise<any[]>, markReported(id: string): Promise<void> }} desk.book
 *   `write` must refuse a second order with the same clearing id. Your database does that with a unique index.
 */
export function createOrderDesk({ exchange, key, systemKey, me, customers, acceptedAccounts = new Map(), accountChanged = () => {}, price, book, fetch = globalThis.fetch, now = Date.now }) {
  const authorization = `Bearer ${systemKey}`;
  const report = (clearingId, outcome, reference) => reportOutcome({ exchange, authorization, clearingId, outcome, reference, fetch });
  const reportDone = async (order) => { if (await report(order.clearingId, 'done', order.number)) await book.markReported(order.clearingId); };

  async function placeOrder(customerKey, instruction) {
    // Who this is comes from your own records, never from the message.
    const from = customers.get(customerKey);
    if (!from) return { status: 401, error: 'unknown_customer' };

    const result = await clearInstruction({ exchange, key, authorization, me, from, instruction, action: 'order.place', acceptAccount: acceptedAccounts.get(from), fetch, now });
    if (result.outcome === 'unknown') return { status: 503, error: 'ask_again' };
    if (result.outcome === 'stop') {
      const { earlier, account } = result;
      if (account) accountChanged(from, account);
      if (earlier) {
        // Cleared for us before: a repeat, or an answer that got lost.
        const written = await book.findByClearing(earlier.id);
        if (written) {
          await reportDone(written);
          // Only the very same instruction gets this order as its answer.
          if (earlier.sameInstruction) return { status: 200, order: written.number };
        } else if (now() - earlier.clearedAt > SURELY_OVER_MS && await report(earlier.id, 'not_done')) {
          // We never wrote it, and by now nobody here will. That gave the number
          // back and ended this instruction.
          return { status: 409, error: 'sign_again' };
        }
      }
      return { status: 409, error: result.code, detail: result.detail };
    }

    // Use what the exchange confirmed, not what the message says.
    const { id, job, details, total, from: sender, expiresAt } = result.clearing;
    // The limits and the approval were about this total. Never charge more.
    if (!total || !within(price(details), total)) {
      await report(id, 'not_done', 'The price is above the total');
      return { status: 409, error: 'price_above_total' };
    }
    let order;
    try {
      if (now() >= expiresAt) throw new Error('too late to start');
      // The details stay together: their names come from a form, so on their own
      // they could overwrite `customer`.
      order = await book.write({ clearingId: id, customer: from, purchaseOrder: job, details, total, orderedBy: `${sender.agent} for ${sender.person.name}`, evidence: result.evidence });
    } catch {
      // We do not know whether it was written. Somebody has to look.
      await report(id, 'unknown');
      return { status: 503, error: 'order_state_unknown' };
    }
    await reportDone(order);
    return { status: 201, order: order.number };
  }

  /**
   * Run this every few minutes. Until the exchange has heard that an order was
   * written, the customer sees no answer, and may free the number after ten
   * minutes.
   */
  async function reportAgain() { for (const order of await book.unreported()) await reportDone(order); }

  return { placeOrder, reportAgain };
}

/** For the example only. A real order book is your database. */
export function memoryBook(prefix = 'SO') {
  const orders = [];
  const reported = new Set();
  return {
    orders,
    findByClearing: async (id) => orders.find((o) => o.clearingId === id) ?? null,
    write: async (order) => {
      if (orders.some((o) => o.clearingId === order.clearingId)) throw new Error('already written');
      const written = { ...order, number: `${prefix}-${orders.length + 1}` };
      orders.push(written);
      return written;
    },
    unreported: async () => orders.filter((o) => !reported.has(o.clearingId)),
    markReported: async (id) => { reported.add(id); },
  };
}
