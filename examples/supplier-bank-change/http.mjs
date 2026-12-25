// SPDX-License-Identifier: Apache-2.0
// How the asking company and the approval service talk: two JSON requests.
//   POST {url}        {"approver", "action"}
//                     201 {"approval", "approve_challenge", "refuse_challenge", "answer_by"}
//   GET  {url}/{id}   200 {"assertion": null or a WebAuthn AuthenticationResponseJSON}
import { ApprovalError } from './approvals.mjs';

const MAX_BYTES = 16_384;
const reply = (status, body) => new Response(JSON.stringify(body), { status,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

/** `authenticate` returns the caller's registered { id, name }. The name shown to people is never taken from a request. */
export const approvalsEndpoint = (service, authenticate) => async (request) => {
  const client = await authenticate(request);
  if (!client) return reply(401, { error: 'invalid_client' });
  const id = new URL(request.url).pathname.match(/\/(apr_[\w-]+)$/)?.[1];
  try {
    if (request.method === 'GET' && id) return reply(200, service.result({ clientId: client.id, approval: id }));
    if (request.method !== 'POST' || id) return reply(405, { error: 'method_not_allowed' });
    const text = await request.text();
    let body = null;
    if (Buffer.byteLength(text) <= MAX_BYTES) try { body = JSON.parse(text); } catch { /* Refused below. */ }
    const { approver, action, ...unknown } = body ?? {};
    if (typeof approver !== 'string' || action === null || typeof action !== 'object' || Array.isArray(action)
      || Object.keys(unknown).length > 0) return reply(400, { error: 'invalid_request' });
    return reply(201, service.create({ clientId: client.id, clientName: client.name, approver, action }));
  } catch (error) {
    if (!(error instanceof ApprovalError)) return reply(500, { error: 'server_error' });
    return reply(error.code === 'not_found' ? 404 : 400, { error: error.code });
  }
};

/** The asking company's side. `url` is fixed when the company signs up with the service. */
export function approvalsClient({ url, authorization, fetch = globalThis.fetch, timeoutMs = 5000 }) {
  async function call(status, target, init) {
    const response = await fetch(target, { redirect: 'error', signal: AbortSignal.timeout(timeoutMs), ...init,
      headers: { authorization, accept: 'application/json', ...init.headers } });
    if (response.status !== status) throw new Error(`approval service answered ${response.status}`);
    return response.json();
  }
  return {
    create: ({ approver, action }) => call(201, url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ approver, action }) }),
    result: ({ approval }) => call(200, `${url}/${encodeURIComponent(approval)}`, { method: 'GET' }),
  };
}
