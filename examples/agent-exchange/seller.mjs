// SPDX-License-Identifier: Apache-2.0
/**
 * The receiving company: an order desk that takes orders from other companies'
 * agents. It keeps its own customer keys and its own order book, and asks the
 * exchange once before it writes an order.
 */
import { clearInstruction, reportOutcome } from '../../lib/exchange/instruction.js';

/** Twice as long as a clearing lasts, so that nothing here can still be about to act on it. */
const SURELY_OVER_MS = 10 * 60 * 1000;

/**
 * @param {object} desk
 * @param {string} desk.exchange  from your company page, like `key`
 * @param {object} desk.key       the exchange's public key
 * @param {string} desk.systemKey
 * @param {string} desk.me        your own web domain
 * @param {Map<string, string>} desk.customers  your customer's key for your API -> their web domain
 * @param {{ findByClearing(id: string): Promise<any>, write(order: any): Promise<any> }} desk.book
 *   `write` must refuse a second order with the same clearing id. Your database does that with a unique index.
 */
export function createOrderDesk({ exchange, key, systemKey, me, customers, book, fetch = globalThis.fetch, now = Date.now }) {
  const authorization = `Bearer ${systemKey}`;
  const report = (clearingId, outcome, reference) => reportOutcome({ exchange, authorization, clearingId, outcome, reference, fetch });

  return async function placeOrder(customerKey, instruction) {
    // Who this is comes from your own records, never from the message.
    const from = customers.get(customerKey);
    if (!from) return { status: 401, error: 'unknown_customer' };

    const result = await clearInstruction({ exchange, key, authorization, me, from, instruction, action: 'order.place', fetch, now });
    if (result.outcome === 'unknown') return { status: 503, error: 'ask_again' };
    if (result.outcome === 'stop') {
      const { earlier } = result;
      if (earlier) {
        // Cleared for us before: a repeat, or an answer that got lost.
        const written = await book.findByClearing(earlier.id);
        if (written) {
          await report(earlier.id, 'done', written.number);
          return { status: 200, order: written.number };
        }
        // We never wrote it, and by now nobody here will. Give the number back.
        if (now() - earlier.clearedAt > SURELY_OVER_MS && await report(earlier.id, 'not_done')) return { status: 503, error: 'ask_again' };
      }
      return { status: 409, error: result.code, detail: result.detail };
    }

    // Use what the exchange confirmed, not what the message says.
    const { id, job, details, from: sender, expiresAt } = result.clearing;
    let order;
    try {
      if (now() >= expiresAt) throw new Error('too late to start');
      order = await book.write({ clearingId: id, customer: from, purchaseOrder: job, ...details, orderedBy: `${sender.agent} for ${sender.person.name}`, evidence: result.evidence });
    } catch {
      // We do not know whether it was written. Somebody has to look.
      await report(id, 'unknown');
      return { status: 503, error: 'order_state_unknown' };
    }
    await report(id, 'done', order.number);
    return { status: 201, order: order.number };
  };
}

/** For the example only. A real order book is your database. */
export function memoryBook(prefix = 'SO') {
  const orders = [];
  return {
    orders,
    findByClearing: async (id) => orders.find((o) => o.clearingId === id) ?? null,
    write: async (order) => {
      if (orders.some((o) => o.clearingId === order.clearingId)) throw new Error('already written');
      const written = { ...order, number: `${prefix}-${orders.length + 1}` };
      orders.push(written);
      return written;
    },
  };
}
