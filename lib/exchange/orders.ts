// SPDX-License-Identifier: Apache-2.0
/**
 * Orders for a company that has no account here.
 *
 * The buying company's agent signs an order and gets a link for it. The agent
 * sends the link itself; we never write to anyone. The page behind the link shows
 * nothing until the reader has typed the buying company's web address, because a
 * link proves nothing about who sent it: a company with a name that looks alike
 * can send one too. Accepting asks the buying company's directory at that moment.
 *
 * Whoever holds the link can accept, so what we say never assumes who that was.
 */
import crypto from 'node:crypto';
import { decodeJwt } from 'jose';
import { epProblem } from '../errors.js';
import { getPublicBaseUrl } from '../env.js';
import { secretFor } from '../crypto/secret-box.js';
import { getGuardedClient } from '../write-guard.js';
import { checkRateLimit } from '../rate-limit.js';
import { normalizeDomain } from '../standing/domain.js';
import { call, companyAccount, read, Refusal, standingSigner } from '../standing/service.js';
import { cleanText, detailsHash, instructionHash, isFields, misfit, needsPerson, termsHash, type Fields, type Instruction } from './instruction.js';
import { answerOn, random, type Answer } from './passkeys.js';
import { confirmedNow, publishedTerms, signedInstruction, signedRecord, withoutAddress, type Agent } from './service.js';

const ORDER = 'order.place';
/** The database decides whether an order was still in time. Do not call it over before that is certain. */
const CLOCK_MARGIN_MS = 60_000;

interface Order {
  order_id: string; organization_id: string; authority_id: string; receiver_domain: string; job: string; fields: Fields;
  total: Instruction['total']; details: Instruction['details']; instruction: string; instruction_hash: string; expires_at: string;
  state: 'waiting' | 'accepted' | 'declined' | 'withdrawn' | 'replaced'; clearing_id: string | null;
}
const orders = () => getGuardedClient().from('exchange_orders').select('order_id, organization_id, authority_id, receiver_domain, job, fields, total, details, instruction, instruction_hash, expires_at, state, clearing_id');
const agentOf = (order: Order): Promise<Agent> => read(getGuardedClient().from('exchange_agents').select('authority_id, organization_id, public_jwk, person_rule').eq('authority_id', order.authority_id).maybeSingle());

// The link can be made again from the order, so a lost reply loses no link and
// the database holds nothing that opens one.
const linkSecret = (order: Order): string => crypto.createHmac('sha256', secretFor('emilia-order-link')).update(order.instruction_hash, 'utf8').digest('base64url');
async function linked(link: unknown): Promise<Order> {
  const [, id, secret] = /^([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$/.exec(typeof link === 'string' ? link : '') ?? [];
  const order = id ? await read<Order | null>(orders().eq('order_id', id).maybeSingle()) : null;
  if (!order || !crypto.timingSafeEqual(Buffer.from(secret), Buffer.from(linkSecret(order)))) throw new Refusal('order_not_found');
  return order;
}

type State = Order['state'] | 'taken' | 'given_back' | 'refused' | 'expired';
/** The order as it is at this moment, and what the person said about it. See exchange_order_state for what each state means. */
async function now(order: Order): Promise<{ state: State; order: Order; said: Answer | null }> {
  const { state, clearing_id } = await call('exchange_order_state', { p_order_id: order.order_id });
  const over = state === 'waiting' && Date.parse(order.expires_at) + CLOCK_MARGIN_MS <= Date.now();
  const said = await answerOn(order.instruction_hash);
  // Approved with a passkey that has been ended since. For the other company the order is simply over.
  const ended = state === 'waiting' && said?.counts === false;
  return { state: over ? 'expired' : ended ? 'given_back' : state, order: { ...order, clearing_id }, said };
}

const jobOf = (order: Order) => read(getGuardedClient().from('exchange_jobs').select('*').eq('clearing_id', order.clearing_id).maybeSingle());

/** What the agent is told. The link comes only once a person who has to approve has approved. */
async function forAgent(asked: Order): Promise<Response | Record<string, unknown>> {
  const { state, order, said } = await now(asked);
  if (state === 'accepted') {
    const { accepted_by: name, reference, reported_at: at } = await jobOf(order);
    // Apart, because anyone with the link can have typed anything.
    return { state, to: order.receiver_domain, confirmation: order.clearing_id, accepted_at: at, typed: { name, reference } };
  }
  if (state === 'taken') {
    // By this same account, perhaps through an earlier order of this very agent. An agent that may still act can know where the job went.
    const { status, valid_to: until } = await read(getGuardedClient().from('authorities').select('status, valid_to').eq('authority_id', order.authority_id).maybeSingle());
    if (status !== 'active' || Date.parse(until) <= Date.now()) return { state };
    const holder = (await read<any[]>(getGuardedClient().from('exchange_jobs').select('clearing_id, receiver_domain, state, released_at').eq('organization_id', order.organization_id).eq('work', ORDER).eq('job_key', order.job.toUpperCase())))
      .filter((job) => job.state === 'done' || (job.state !== 'not_done' && (!job.released_at || job.receiver_domain === order.receiver_domain)))
      .sort((a, b) => Number(Boolean(a.released_at)) - Number(Boolean(b.released_at)))[0];
    return { state, ...(holder ? { to: holder.receiver_domain, clearing_id: holder.clearing_id, outcome: holder.state } : {}) };
  }
  if (state === 'refused') throw new Refusal('person_refused');
  if (state === 'given_back' && said?.counts === false) throw new Refusal('approval_ended');
  if (state !== 'waiting') return { state };
  const { person_rule: rule } = await agentOf(order);
  if (!said && needsPerson(rule, { ...order, action: ORDER })) {
    const asked = await call('ask_exchange_approval', {
      p_organization_id: order.organization_id, p_authority_id: order.authority_id, p_instruction_hash: order.instruction_hash, p_instruction: order.instruction, p_fields: order.fields,
      p_expires_at: order.expires_at, p_yes_challenge: random(), p_no_challenge: random(),
    });
    return { state: 'person_must_approve', approve: `${getPublicBaseUrl()}/company/approve#${asked.approval_id}`, expires_at: order.expires_at };
  }
  return { state, page: `${getPublicBaseUrl()}/order#${order.order_id}.${linkSecret(order)}`, expires_at: order.expires_at };
}

/** An agent offers an order, or asks what became of it. */
export async function offer(body: Record<string, any>): Promise<Response | Record<string, unknown>> {
  const from = normalizeDomain(body.from);
  if (!from || typeof body.instruction !== 'string') throw new Refusal('invalid_request');
  // Asking again works after the order has run out too. Otherwise an acceptance
  // in the last second would stay unknown to the agent.
  const find = (hash: string) => read<Order | null>(orders().eq('instruction_hash', hash).maybeSingle());
  const before = await find(instructionHash(body.instruction));
  if (before?.instruction === body.instruction) return forAgent(before);

  const signed = await signedInstruction(body.instruction, from);
  if (signed instanceof Response) return signed;
  const { agent, instruction } = signed;
  // Signed as a link. Otherwise anyone who saw an order meant for a company's own system could make a link of it.
  if (!instruction.link || instruction.action !== ORDER || instruction.to === from || !isFields(body.fields)) throw new Refusal('invalid_request');
  if (instruction.terms !== termsHash(body.fields)) throw new Refusal('fields_not_signed');
  const wrong = misfit(body.fields, instruction.details);
  if (wrong !== null) return epProblem(409, 'details_do_not_fit', `The details do not match the fields at "${wrong}".`, { field: wrong });
  if (!instruction.total) throw new Refusal('total_missing');
  if (!(await checkRateLimit(`${agent.authority_id}>${instruction.to}`, 'exchange_approval')).allowed
    || !(await checkRateLimit(agent.authority_id, 'exchange_question')).allowed) throw new Refusal('too_many_requests');
  // A company that said what agents have to bring gets exactly that, and not a way around it.
  if ((await publishedTerms(instruction.to)).some((terms) => terms.action_type === ORDER)) throw new Refusal('takes_orders_here');
  await call('offer_exchange_order', {
    p_authority_id: agent.authority_id, p_receiver_domain: instruction.to, p_job: instruction.job, p_fields: body.fields, p_total: instruction.total, p_details: instruction.details,
    p_details_hash: detailsHash(instruction.details), p_instruction: body.instruction, p_instruction_hash: instruction.hash, p_signed_at: new Date(instruction.signedAt * 1000).toISOString(), p_expires_at: new Date(instruction.expiresAt * 1000).toISOString(),
  });
  return forAgent((await find(instruction.hash))!);
}

/** The order behind a link, for a reader who typed the right company. Says nothing about who did send it otherwise. */
async function opened(body: Record<string, any>) {
  const typed = normalizeDomain(body.company);
  if (!typed) return epProblem(400, 'invalid_domain', 'Type the web address of the company, for example acme.com.');
  const order = await linked(body.link);
  const sender = await companyAccount(order.organization_id);
  if (sender.domain !== typed) throw new Refusal('different_buyer');
  return { order, sender };
}

const accepted = async (order: Order) => {
  const job = await jobOf(order);
  return { confirmation: order.clearing_id, confirmed_at: job.confirmed_at, accepted_at: job.reported_at, accepted_by: job.accepted_by, reference: job.reference, record: await signedRecord(job) };
};

/** What the page shows. Nothing here says the order still holds: that is asked when it is accepted. */
export async function show(body: Record<string, any>): Promise<Response | Record<string, unknown>> {
  const found = await opened(body);
  if (found instanceof Response) return found;
  const { sender } = found;
  const { state, order, said } = await now(found.order);
  const db = getGuardedClient();
  const agent = await read(db.from('authorities').select('subject_ref, delegation_parent').eq('authority_id', order.authority_id).maybeSingle());
  const { subject_ref: email } = await read(db.from('authorities').select('subject_ref').eq('authority_id', agent.delegation_parent).maybeSingle());
  const person = await read(db.from('company_people').select('display_name').eq('organization_id', order.organization_id).eq('subject_ref', email).maybeSingle());
  return {
    state, from: sender.domain, since: sender.verified_at, to: order.receiver_domain, agent: agent.subject_ref, person: person.display_name,
    ...(said?.decision === 'yes' ? { approved_at: said.decided_at, passkey: withoutAddress(said.passkey) } : { approved_at: null, passkey: null }), job: order.job, total: order.total, expires_at: order.expires_at,
    // In the order the agent wrote them. Its signature was checked when this was stored.
    details: Object.entries(decodeJwt(order.instruction).details as Order['details']).map(([name, value]) => ({ label: order.fields[name].label, value })),
    ...(state === 'accepted' ? { accepted: await accepted(order) } : {}),
  };
}

/** Accept or decline, through the link. */
export async function respond(body: Record<string, any>): Promise<Response | Record<string, unknown>> {
  if (!['accept', 'decline'].includes(body.answer)) throw new Refusal('invalid_request');
  const found = await opened(body);
  if (found instanceof Response) return found;
  if (body.answer === 'decline') {
    await call('close_exchange_order', { p_order_id: found.order.order_id, p_state: 'declined', p_organization_id: null });
    return { state: 'declined' };
  }
  // First, so that a link that is over says nothing about the person behind it, and costs their directory nothing.
  const { state, order, said } = await now(found.order);
  // `before`: somebody accepted it earlier. It may have been this reader, when the reply got lost, or another company with the same link.
  if (state === 'accepted') return { state, before: true, accepted: await accepted(order) };
  if (state === 'taken') throw new Refusal('order_taken');
  if (state === 'refused') throw new Refusal('person_refused');
  if (state !== 'waiting') throw new Refusal('order_not_open');
  if (!cleanText(body.name, 200) || (body.reference !== undefined && !cleanText(body.reference, 200))) throw new Refusal('invalid_request');
  if (!(await standingSigner())) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
  if (!(await checkRateLimit(order.order_id, 'exchange_order')).allowed) throw new Refusal('too_many_requests');

  const agent = await agentOf(order);
  const person = needsPerson(agent.person_rule, { ...order, action: ORDER });
  if (person && !said) throw new Refusal('person_must_approve');
  const confirmed = await confirmedNow(agent, ORDER);
  if (confirmed === 'unknown') return epProblem(503, 'temporarily_unavailable', 'We could not find out just now, so nothing was accepted. Do not fill the order yet. Try again.');
  if (confirmed === 'no') throw new Refusal('may_not_act');
  const result = await call('accept_exchange_order', {
    p_order_id: order.order_id, p_name: body.name, p_reference: body.reference ?? null, p_needs_person: person, p_confirmed_at: new Date(confirmed.at * 1000).toISOString(),
  });
  if (!result.clearing_id) throw new Refusal(result.state === 'taken' ? 'order_taken' : 'order_not_open');
  return { state: 'accepted', ...(result.before ? { before: true } : {}), accepted: await accepted({ ...order, clearing_id: result.clearing_id }) };
}
