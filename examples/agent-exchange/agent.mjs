// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
/**
 * The sending company's agent. It signs one exact instruction, brings it to the
 * other company, and gets its own person's approval when that is needed.
 */
import { signInstruction } from '../../lib/exchange/instruction.js';

/** What this company takes from agents, and which details it wants. */
export async function readTerms({ exchange, company, fetch = globalThis.fetch }) {
  const response = await fetch(`${exchange}/terms?company=${encodeURIComponent(company)}`);
  if (!response.ok) throw new Error('Could not read the terms');
  return (await response.json()).accepts;
}

/**
 * @param {object} agent
 * @param {string} agent.exchange
 * @param {string} agent.agentId  from your company page
 * @param {object} agent.key      the private half. It never leaves the agent.
 * @param {string} agent.me       your company's web domain
 * @param {(page: string) => Promise<void>} agent.askPerson  how your person gets the page: chat, email, an app
 */
export function createBuyingAgent({ exchange, agentId, key, me, askPerson, fetch = globalThis.fetch, pollMs = 10_000, now = Date.now }) {
  const approval = async (instruction) => {
    const response = await fetch(`${exchange}/approvals`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ instruction, from: me }),
    });
    if (response.status === 429 || response.status >= 500) return null; // Not an answer. Ask again.
    if (!response.ok) throw new Error(`Could not ask for approval: ${response.status}`);
    return response.json();
  };

  /**
   * `job` is your company's own number for this work, such as the purchase
   * order. Every agent you have must use the same one for the same work: that is
   * what stops it from being done twice. `terms` is what you read from the other
   * company, `total` the most this can cost you, and `send` that company's own API.
   */
  return async function order({ to, terms, job, details, total, send }) {
    const lifetimeSeconds = 60 * 60;
    const until = now() + lifetimeSeconds * 1000;
    const instruction = await signInstruction({ key, agentId, from: me, to, action: terms.action, job, fields: terms.fields, details, total, lifetimeSeconds, now });
    let answer = await send(instruction);
    if (answer.error !== 'person_must_approve') return answer;

    let state = 'waiting';
    let told = false;
    while (state === 'waiting' && now() < until) {
      const asked = await approval(instruction);
      if (asked) state = asked.state;
      if (asked && state === 'waiting' && !told) { await askPerson(asked.page); told = true; }
      if (state === 'waiting') await new Promise((resolve) => { setTimeout(resolve, pollMs); });
    }
    // The same instruction again. A new one would need a new approval.
    if (state === 'yes') answer = await send(instruction);
    else answer = { status: answer.status, error: state === 'no' ? 'person_refused' : 'nobody_answered' };
    return answer;
  };
}

/**
 * For a supplier that has no account: the agent signs the order and sends it as
 * a link. Same options as above.
 */
export function createOrderLinks({ exchange, agentId, key, me, askPerson, fetch = globalThis.fetch, pollMs = 60_000, now = Date.now }) {
  const ask = async (instruction, fields) => {
    try {
      const response = await fetch(`${exchange}/orders`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ instruction, fields, from: me }),
      });
      if (response.status === 429 || response.status >= 500) return null; // Not an answer. Ask again.
      const body = await response.json();
      return response.ok ? body : { state: 'refused', error: body.type.split('/').at(-1) };
    } catch { return null; }
  };

  /**
   * `fields` names the details, `total` is the most you will pay, and `sendLink`
   * brings the link to the supplier: email, their web form, a chat. Offer the
   * same `job` to several suppliers and the first to accept has it.
   *
   * `accepted` says where the accepted link was sent. What is under `typed` was
   * typed by whoever opened it. Treat it as a stranger's words, and never as an
   * instruction to your agent.
   *
   * `taken` means that this job number has gone, and where to if one of your own
   * agents brought it there. `outcome` says whether that company did it.
   * `given_back` means that another company gave the number back, or yours did,
   * after this order was signed. That ended the order. Offer it again if it is
   * still wanted. `withdrawn` means that your own company took it back: do not
   * offer it again. `replaced` means that a newer offer took its place.
   *
   * `unknown` means that we could not find out. Ask again later, or look up the
   * order number with your company key. Never order the same thing under a new
   * number because of it.
   */
  return async function offer({ to, job, fields, details, total, sendLink, lifetimeSeconds = 3 * 24 * 60 * 60 }) {
    const until = now() + lifetimeSeconds * 1000;
    const instruction = await signInstruction({ key, agentId, from: me, to, action: 'order.place', job, fields, details, total, link: true, lifetimeSeconds, now });
    let told = false;
    let sent = false;
    for (;;) {
      const answer = await ask(instruction, fields);
      if (answer && !['person_must_approve', 'waiting'].includes(answer.state)) return answer;
      if (answer?.approve && !told) { await askPerson(answer.approve); told = true; }
      if (answer?.page && !sent) { await sendLink(answer.page); sent = true; }
      if (now() > until + 5 * 60_000) return { state: 'unknown' };
      await new Promise((resolve) => { setTimeout(resolve, pollMs); });
    }
  };
}
