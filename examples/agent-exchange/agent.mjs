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
