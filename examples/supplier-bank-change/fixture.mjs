// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
// Test scaffolding for one supplier (Northwind) and one buyer (Acme): software
// passkeys, an in-memory authority registry and an in-memory company directory.
// No real person, device, company or bank account.
//
// The account messages go through EMILIA's real SCIM parser and the questions
// go through its real authority resolver and introspection endpoint. The step
// from "account off" to "authority ended" is a database trigger in production.
// Here it is copied in memory. tests/directory-shutoff-authority-postgres
// .integration.test.ts runs the real one.
import crypto from 'node:crypto';
import { applyPatch } from '../../lib/scim/core.js';
import { snapshotStore } from '../../lib/authority/store.js';
import { askStanding, handleStandingRequest, newStandingHandle } from '../../lib/authority/standing.js';
import { createApprovalService } from './approvals.mjs';
import { ACTION, createBuyer } from './buyer.mjs';
import { approvalsClient, approvalsEndpoint } from './http.mjs';

export const FRIDAY = Date.parse('2027-01-08T16:00:00Z');
export const MONDAY = Date.parse('2027-01-11T09:00:00Z');
export const RP = { rpId: 'approvals.example', origin: 'https://approvals.example' };
const ISSUER = 'https://authority.example';
const BUYER = 'https://acme.example';
const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest();
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');

/** What each product's documentation says it sends when an account is turned off. */
export const SHUT_OFF = Object.freeze({
  okta: { schemas: [PATCH], Operations: [{ op: 'replace', value: { active: false } }] },
  // Microsoft Entra's default sends the text "False", not a boolean.
  entra: { schemas: [PATCH], Operations: [{ op: 'Replace', path: 'active', value: 'False' }] },
});

export function softwarePasskey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const cose = Buffer.concat([Buffer.from('a5010203262001215820', 'hex'), Buffer.from(x, 'base64url'),
    Buffer.from('225820', 'hex'), Buffer.from(y, 'base64url')]);
  const id = b64u(crypto.randomBytes(16));
  let count = 0;
  return {
    credential: () => ({ id, publicKey: new Uint8Array(cose), counter: 0 }),
    sign(options, { origin = RP.origin, rpId = options.rpId, flags = 0x05, client = {} } = {}) {
      const counter = Buffer.alloc(4);
      counter.writeUInt32BE(count += 1);
      const authData = Buffer.concat([sha256(rpId), Buffer.from([flags]), counter]);
      const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin, crossOrigin: false, ...client }));
      return { id, rawId: id, type: 'public-key', clientExtensionResults: {}, response: {
        clientDataJSON: b64u(clientData), authenticatorData: b64u(authData),
        signature: b64u(crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), privateKey)) } };
    },
  };
}

export function createWorld({ writes = 'ok', writeTimeoutMs } = {}) {
  const clock = { at: FRIDAY };
  const now = () => clock.at;

  // ---- The supplier, Northwind: Dana approves bank changes; an AI agent works for Dana.
  const account = { schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], id: '1', userName: 'dana@northwind.example', active: true };
  const directory = { online: true, account, suspended: false };
  const registry = { epoch: 1, online: true, entries: [
    { authority_id: 'auth-dana', organization_id: 'northwind', subject_type: 'human_approver', subject_ref: account.userName,
      role: 'controller', assurance_class: 'A', status: 'active', valid_from: '2026-01-01T00:00:00Z', action_scopes: [ACTION] },
    { authority_id: 'auth-agent', organization_id: 'northwind', subject_type: 'agent', subject_ref: 'agent-7', role: 'assistant',
      assurance_class: 'C', status: 'active', valid_from: '2026-01-01T00:00:00Z', action_scopes: [ACTION], delegation_parent: 'auth-dana' },
  ] };
  const dana = softwarePasskey();

  // ---- EMILIA: takes the supplier's account messages, answers the buyer's question.
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const danaHandle = newStandingHandle();
  const agentHandle = newStandingHandle();
  const handles = new Map([
    [danaHandle.handleHash, { audience: BUYER, organization_id: 'northwind', authority_id: 'auth-dana', action_type: ACTION, subject: 'approver-1' }],
    [agentHandle.handleHash, { audience: BUYER, organization_id: 'northwind', authority_id: 'auth-agent', action_type: ACTION, subject: 'approver-1', actor: 'agent-7' }],
  ]);
  const endpoint = {
    signer: { issuer: ISSUER, key: privateKey, kid: 'k1', alg: 'ES256' }, now,
    authenticate: async (request) => (request.headers.get('authorization') === 'Bearer acme-secret' ? BUYER
      : request.headers.get('authorization') === 'Bearer other-secret' ? 'https://other.example' : null),
    handles: { find: async (hash) => handles.get(hash) ?? null },
    store: { resolveContext: async (input) => (registry.online ? snapshotStore(registry).resolveContext(input)
      : { unavailable: true, record: null, snapshot: null }) },
    directory: { confirm: async () => {
      await directory.wait;
      if (!directory.online) throw new Error('directory unreachable');
      return { enabled: directory.account.active && !directory.suspended, at: directory.lastSaid ?? now() };
    } },
  };
  /** A message from the supplier's login system, exactly as its vendor documents it. */
  function receiveAccountMessage(message) {
    const patched = applyPatch(directory.account, message);
    if (patched.error) throw new Error(patched.error.detail);
    const wasActive = directory.account.active;
    directory.account = patched.resource;
    if (wasActive && !directory.account.active) { // The production trigger, copied.
      registry.epoch += 1;
      for (const entry of registry.entries) {
        if (entry.subject_type === 'human_approver' && entry.subject_ref === directory.account.userName) {
          Object.assign(entry, { status: 'revoked', revoked_at: new Date(now()).toISOString() });
        }
      }
    }
  }

  const service = { online: true, answer: (request) => handleStandingRequest(request, endpoint) };
  const ask = (party, options = {}) => askStanding({
    endpoint: `${ISSUER}/introspect`, issuer: ISSUER, key: publicKey, alg: 'ES256', clientId: BUYER, handle: party.handle,
    expected: { subject: party.subject, actor: party.actor, action_type: ACTION }, maxAgeSeconds: 60,
    authorization: 'Bearer acme-secret', now,
    fetch: async (url, init) => {
      if (!service.online) throw new Error('connection refused');
      return service.answer(new Request(url, { ...init, signal: undefined }));
    }, ...options });

  // ---- The buyer, Acme.
  const approvals = createApprovalService({ ...RP, people: new Map([['dana', dana.credential()]]), now });
  const suppliers = new Map([['sup-42', { name: 'Northwind Parts', account: 'acct-0017',
    approver: { person: 'dana', credential: dana.credential(), handle: danaHandle.handle, subject: 'approver-1' },
    agents: { 'agent-7': { handle: agentHandle.handle, subject: 'approver-1', actor: 'agent-7' } } }]]);
  const answerApprovals = approvalsEndpoint(approvals, async (request) => ({ 'Bearer acme-secret': { id: BUYER, name: 'Acme' },
    'Bearer other-secret': { id: 'https://other.example', name: 'Other' } })[request.headers.get('authorization')] ?? null);
  const approvalsAs = (authorization) => approvalsClient({ url: `${RP.origin}/approvals`, authorization,
    fetch: (url, init) => answerApprovals(new Request(url, { ...init, signal: undefined })) });
  const wire = approvalsAs('Bearer acme-secret');
  const written = [];
  const buyer = createBuyer({ approvals: wire, approvalSite: RP, suppliers, now, writeTimeoutMs,
    mayAct: async (party) => (await ask(party)).standing,
    records: {
      write: async (change) => {
        if (writes === 'lost_request') throw new Error('connection closed');
        written.push(change);
        if (writes === 'lost_reply') throw new Error('reply lost');
        if (writes === 'hangs') return new Promise(() => {});
        return { written: true };
      },
      find: async (operation) => written.some((change) => change.operation === operation),
    } });

  const answer = (made, decision = 'approved', { key = dana, signing } = {}) => {
    const at = { approval: made.approval, person: 'dana' };
    return approvals.page.answer({ ...at, response: key.sign(approvals.page.choose({ ...at, decision }), signing) });
  };
  /** Friday: a change is requested and Dana signs. */
  async function friday({ agent = null, decision = 'approved', to = 'acct-0018' } = {}) {
    const made = await buyer.request({ supplier: 'sup-42', new_account: to, agent });
    await answer(made, decision);
    await buyer.collect(made.operation);
    return made;
  }
  const change = (made, to = 'acct-0018') => buyer.apply(made.operation, { supplier: 'sup-42', new_account: to });
  return { clock, directory, registry, handles, endpoint, service, approvals, approvalsAs, answerApprovals, wire, buyer, suppliers, written, dana, danaHandle, agentHandle,
    publicKey, ask, answer, friday, change, receiveAccountMessage, ISSUER, BUYER };
}
