// SPDX-License-Identifier: Apache-2.0
/**
 * @emilia-protocol/openai-guard/receipt — EMILIA's real v1 signoff ceremony.
 *
 * Thin, faithful clients for the live v1 endpoints. tests/signoff-request-clients.test.ts
 * in the repository puts their requests to the real route handlers:
 *
 *   mintReceipt    → POST /api/v1/trust-receipts            (runs the verified policy engine server-side)
 *   requestSignoff → POST /api/v1/signoffs/request          (on a signoff_required receipt)
 *   approveSignoff → POST /api/v1/signoffs/{signoffId}/approve   (the named approver's own API key)
 *   rejectSignoff  → POST /api/v1/signoffs/{signoffId}/reject
 *
 * Flow: mint a pre-action receipt → if `signoff_required`, request signoff from a
 * named approver → that person decides on their own device, at
 * /signoff/{signoffId} → proceed. approveSignoff and rejectSignoff take an API key
 * in place of the device. That does not establish human presence, and the service
 * refuses it when the receipt requires Class A. Offline-verify a signed
 * EP-RECEIPT-v1 with @emilia-protocol/verify.
 *
 * Every call needs an EP API key (Authorization: Bearer …).
 */

import { redirectTarget } from './redirect.js';

const DEFAULT_BASE = 'https://www.emiliaprotocol.ai';
type AnyRecord = Record<string, any>;

function normalizeBase(base: string, allowInsecureHttp = false): string {
  const value = new URL(base);
  const host = value.hostname.replace(/\.$/, '').toLowerCase();
  const loopback = host === 'localhost' || host.endsWith('.localhost')
    || host === '127.0.0.1' || host === '::1';
  if (!['https:', 'http:'].includes(value.protocol) || value.username || value.password
      || value.search || value.hash || !['', '/'].includes(value.pathname)) {
    throw new Error('EMILIA base must be an absolute origin without credentials, query, or fragment');
  }
  if (value.protocol === 'http:' && !loopback && allowInsecureHttp !== true) {
    throw new Error('EMILIA cleartext remote base refused');
  }
  return value.origin;
}

async function epPost(base: string, pathname: string, apiKey: string, body: AnyRecord, fetchImpl: any, allowInsecureHttp = false): Promise<AnyRecord> {
  const doFetch = fetchImpl || globalThis.fetch;
  if (!doFetch) throw new Error('no fetch implementation available; pass { fetchImpl }');
  const endpoint = `${normalizeBase(base, allowInsecureHttp)}${pathname}`;
  const res = await doFetch(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
    redirect: 'manual',
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const target = redirectTarget(res, endpoint);
    const detail = target
      ? `redirected to ${target}; redirects are refused. Set base to the address that serves the API.`
      : data.detail || data.title || JSON.stringify(data).slice(0, 160);
    const err: Error & { status?: number; body?: unknown } = (
      new Error(`EMILIA ${pathname} ${res.status}: ${detail}`)
    );
    err.status = res.status;
    err.body = data;
    throw err;
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(`EMILIA ${pathname}: malformed response`);
  return data;
}

/**
 * Mint a pre-action trust receipt. The server runs the formally-verified
 * evaluateGuardPolicy and returns { receipt_id, decision, signoff_required,
 * action_hash, policy_hash, canonical_action, ... }.
 *
 * @param {object} o organization_id, action_type (a GUARD_ACTION_TYPES value),
 *   target_resource_id (all required); plus optional amount, currency,
 *   target_changed_fields, risk_flags, before_state, after_state, enforcement_mode.
 */
export function mintReceipt({ apiKey, base = DEFAULT_BASE, fetchImpl, allowInsecureHttp, ...receipt }: AnyRecord = {}): Promise<AnyRecord> {
  if (!apiKey) throw new Error('mintReceipt: apiKey is required');
  for (const f of ['organization_id', 'action_type', 'target_resource_id']) {
    if (!receipt[f]) throw new Error(`mintReceipt: ${f} is required`);
  }
  return epPost(base, '/api/v1/trust-receipts', apiKey, receipt, fetchImpl, allowInsecureHttp);
}

/**
 * Request signoff on a receipt that came back signoff_required=true.
 *
 * approver_id names the person who has to decide: the ID they enrolled with
 * (3-128 letters, digits or : _ . @ -). The service requires it, except for a
 * receipt minted with a quorum_policy, which names its own approvers.
 *
 * @param {{ apiKey?: string, base?: string, fetchImpl?: typeof fetch, allowInsecureHttp?: boolean, receipt_id?: string, approver_id?: string, comment?: string, expires_in_minutes?: number }} [o]
 */
export function requestSignoff({ apiKey, base = DEFAULT_BASE, fetchImpl, allowInsecureHttp, receipt_id, approver_id, comment, expires_in_minutes }: AnyRecord = {}): Promise<AnyRecord> {
  if (!apiKey) throw new Error('requestSignoff: apiKey is required');
  if (!receipt_id) throw new Error('requestSignoff: receipt_id is required');
  return epPost(base, '/api/v1/signoffs/request', apiKey, { receipt_id, approver_id, comment, expires_in_minutes }, fetchImpl, allowInsecureHttp);
}

/**
 * The named approver approves the signoff with their own API key. This
 * software/API-key path enforces separation of duty, but does not prove human
 * presence. When the receipt requires Class A, the service refuses it and the
 * approver has to sign on their device.
 *
 * approved_action_hash is the action_hash of the receipt being approved.
 *
 * @param {{ apiKey?: string, base?: string, fetchImpl?: typeof fetch, allowInsecureHttp?: boolean, signoff_id?: string, approved_action_hash?: string, comment?: string }} [o]
 */
export function approveSignoff({ apiKey, base = DEFAULT_BASE, fetchImpl, allowInsecureHttp, signoff_id, approved_action_hash, comment }: AnyRecord = {}): Promise<AnyRecord> {
  if (!apiKey) throw new Error("approveSignoff: apiKey is required (the approving human's key)");
  if (!signoff_id) throw new Error('approveSignoff: signoff_id is required');
  if (!approved_action_hash) throw new Error('approveSignoff: approved_action_hash is required (the action_hash of the receipt)');
  return epPost(base, `/api/v1/signoffs/${encodeURIComponent(signoff_id)}/approve`, apiKey, { approved_action_hash, comment }, fetchImpl, allowInsecureHttp);
}

/**
 * Reject a signoff, on the same terms as approveSignoff.
 *
 * @param {{ apiKey?: string, base?: string, fetchImpl?: typeof fetch, allowInsecureHttp?: boolean, signoff_id?: string, approved_action_hash?: string, comment?: string }} [o]
 */
export function rejectSignoff({ apiKey, base = DEFAULT_BASE, fetchImpl, allowInsecureHttp, signoff_id, approved_action_hash, comment }: AnyRecord = {}): Promise<AnyRecord> {
  if (!apiKey) throw new Error('rejectSignoff: apiKey is required');
  if (!signoff_id) throw new Error('rejectSignoff: signoff_id is required');
  if (!approved_action_hash) throw new Error('rejectSignoff: approved_action_hash is required (the action_hash of the receipt)');
  return epPost(base, `/api/v1/signoffs/${encodeURIComponent(signoff_id)}/reject`, apiKey, { approved_action_hash, comment }, fetchImpl, allowInsecureHttp);
}

/**
 * Offline-verify a signed EP-RECEIPT-v1 document. Kept optional so this package
 * stays dependency-free — install @emilia-protocol/verify to use it.
 */
export async function verifyReceipt(doc: AnyRecord, publicKeyBase64url: string): Promise<any> {
  let verify;
  try {
    ({ verifyReceipt: verify } = await import('@emilia-protocol/verify'));
  } catch {
    throw new Error('verifyReceipt: run `npm i @emilia-protocol/verify` to verify receipts offline');
  }
  return verify(doc, publicKeyBase64url);
}

export default { mintReceipt, requestSignoff, approveSignoff, rejectSignoff, verifyReceipt };
