// SPDX-License-Identifier: Apache-2.0
//
// EP-APPROVAL-v1 — portable receipt-acquisition client and closed validation
// rules. The authorization endpoint is discovery, never authority: the
// relying service still verifies the returned EP-RECEIPT-v1 offline under its
// own pinned issuer keys and exact action binding.

import crypto from 'node:crypto';
import { strictJsonGate } from './strict-json.js';

type JsonObject = Record<string, any>;
type FetchLike = typeof fetch;
type RequesterAuthorization = string | (() => string | Promise<string>);

export const EP_APPROVAL_FLOW = 'EP-APPROVAL-v1';
export const APPROVAL_REQUEST_ID_PATTERN = /^apr_[a-f0-9]{32}$/;
export const APPROVAL_POLL_TOKEN_PATTERN = /^apt_[a-f0-9]{48}$/;
export const APPROVAL_IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
export const APPROVAL_STATUSES = Object.freeze([
  'pending',
  'indeterminate',
  'approved',
  'denied',
  'expired',
  'cancelled',
] as const);

// How an issuer records the state of the human approval in the signed
// `payload.authorization` block (docs/EP-ENFORCEMENT-POINT-SPEC.md, section 4).
// `signoff_required` stays true after the approval is given, and one granted
// state is spelled `approved_pending_consume`, so neither the flag nor the word
// "pending" means anything on its own.
const APPROVAL_GRANTED_STATES: ReadonlySet<unknown> = new Set([
  'approved', 'approved_pending_consume',
]);
// The approval was given and then used, once. That is evidence of one use and
// never a permission for another one (docs/EP-ENFORCEMENT-POINT-SPEC.md, C-14).
const APPROVAL_CONSUMED_STATE = 'consumed';
const APPROVAL_NOT_GRANTED_STATES: ReadonlySet<unknown> = new Set([
  'pending', 'pending_signoff', 'challenge_issued', 'challenge_viewed',
  'denied', 'rejected', 'refused', 'declined', 'amended', 'expired', 'revoked',
  'cancelled', 'canceled', 'withdrawn', 'superseded', 'indeterminate', 'observed',
]);

const MAX_APPROVAL_RESPONSE_BYTES = 1024 * 1024;
const SHA256_PATTERN = /^sha256:[a-f0-9]{64}$/;
const CAID_PATTERN = /^canactid:1:[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*\.[1-9][0-9]*:[a-z0-9]+(?:-[a-z0-9]+)*:[A-Za-z0-9_-]{43}$/;
const FIELD_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const REQUESTER_BEARER = /^Bearer (?:ep|ept)_[A-Za-z0-9._~-]{8,512}$/;
const REFUSAL_CODE = /^[a-z][a-z0-9_]{0,63}$/;

// The members of `required` in the answer 428 (or 402) of this package: from the
// middleware, `makeReceiptGate` and the edge handler, and from the guards for Gate and
// MCP that build on them. The first line says what has to be approved, and only those
// members are sent on. The others tell the caller where to go and what to bring back.
// `retry_with` is what @emilia-protocol/mcp-guard adds. Add a name here when an answer
// gets a new member.
const CHALLENGE_MEMBERS: ReadonlySet<string | symbol> = new Set([
  'action', 'action_hash', 'required_fields', 'caid_selector',
  'manifest', 'status', 'challenge_header', 'proof_header', 'header', 'acceptable_issuers',
  'assurance_class', 'quorum', 'max_age_sec', 'authorization', 'how', 'learn_more', 'retry_with',
]);

function isPlainObject(value: unknown): value is JsonObject {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function exactKeys(value: JsonObject, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  return actual.length === expected.length
    && actual.every((key, index) => key === [...expected].sort()[index]);
}

function canonicalizeApprovalAction(
  value: unknown,
  path = '$',
  depth = 0,
  ancestors = new Set<object>(),
): string {
  if (depth > 32) throw new Error(`json_too_deep:${path}`);
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error(`non_json_number:${path}`);
    return JSON.stringify(value);
  }
  if (typeof value !== 'object') throw new Error(`non_json_value:${path}`);
  if (ancestors.has(value)) throw new Error(`cyclic_json:${path}`);
  ancestors.add(value);
  try {
  if (Array.isArray(value)) {
    if (value.length > 64) throw new Error(`json_array_too_large:${path}`);
      const ownKeys = Reflect.ownKeys(value);
      const expected = new Set([
        'length',
        ...Array.from({ length: value.length }, (_, index) => String(index)),
      ]);
      if (ownKeys.some((key) => typeof key !== 'string')
          || ownKeys.length !== expected.size
          || ownKeys.some((key) => !expected.has(key as string))) {
        throw new Error(`json_array_members_invalid:${path}`);
      }
      const members: string[] = [];
      for (let index = 0; index < value.length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor || !('value' in descriptor)) {
          throw new Error(`json_array_accessor_invalid:${path}[${index}]`);
        }
        members.push(canonicalizeApprovalAction(
          descriptor.value,
          `${path}[${index}]`,
          depth + 1,
          ancestors,
        ));
      }
      return `[${members.join(',')}]`;
  }
  if (!isPlainObject(value)) throw new Error(`non_plain_object:${path}`);
    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.some((key) => typeof key !== 'string')) {
      throw new Error(`json_symbol_member:${path}`);
    }
    const keys = (ownKeys as string[]).sort();
  if (keys.length > 64) throw new Error(`json_object_too_large:${path}`);
    const members: string[] = [];
  for (const key of keys) {
    if (FORBIDDEN_KEYS.has(key)) throw new Error(`forbidden_key:${path}.${key}`);
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || descriptor.enumerable !== true || !('value' in descriptor)) {
        throw new Error(`json_object_member_invalid:${path}.${key}`);
      }
      members.push(`${JSON.stringify(key)}:${canonicalizeApprovalAction(
        descriptor.value,
        `${path}.${key}`,
        depth + 1,
        ancestors,
      )}`);
  }
    return `{${members.join(',')}}`;
  } finally {
    ancestors.delete(value);
  }
}

/**
 * Why this signed payload does not record a given approval, or null.
 *
 * Refuses a payload that records its approval as open or refused
 * (`approval_not_granted`, `assurance_decision_not_approved`) or as already used
 * (`approval_already_consumed`), and a payload that asks for an approval and
 * records none (`approval_not_recorded`). The payload is application-defined, so
 * a status that is not listed here, or an `authorization` block in another
 * vocabulary, records nothing.
 *
 * Null means the issuer signed that the approval was given, or that none was
 * needed. That is the issuer's statement. Only Class-A or quorum evidence
 * proves the person's own answer.
 *
 * `allowUnrecordedApproval: true` accepts a payload that asks for an approval and
 * records none. Use it when the approval is verified separately, or when the
 * issuer is known to sign only after the person has approved. It never waives a
 * recorded refusal.
 *
 * `allowConsumedApproval: true` is for a tool that only reads receipts, such as an
 * audit. Never set it in front of something that runs the action.
 *
 * Exported for custom verifiers. Call it only on a payload whose issuer
 * signature has been verified.
 */
export function recordedApprovalRefusal(
  payload: unknown,
  { allowUnrecordedApproval = false, allowConsumedApproval = false }:
    { allowUnrecordedApproval?: boolean; allowConsumedApproval?: boolean } = {},
): { reason: string; detail: string } | null {
  // Read any object, plain or not: one skipped here could hide a refusal.
  const isRecord = (value: unknown): value is JsonObject => (
    value !== null && typeof value === 'object' && !Array.isArray(value)
  );
  if (!isRecord(payload)) return { reason: 'approval_not_recorded', detail: 'the payload is not an object' };
  const claim = isRecord(payload.claim) ? payload.claim : {};
  const record = payload.authorization;
  let granted = false;
  let missing = '';
  if (isRecord(record)) {
    const status = typeof record.status === 'string' ? record.status.toLowerCase() : record.status ?? null;
    if (APPROVAL_NOT_GRANTED_STATES.has(status)) {
      return { reason: 'approval_not_granted', detail: `authorization.status is "${status}"` };
    }
    if (status === APPROVAL_CONSUMED_STATE && allowConsumedApproval !== true) {
      return { reason: 'approval_already_consumed', detail: 'authorization.status is "consumed": the approval has already been used' };
    }
    const required = ![undefined, null, false].includes(record.signoff_required);
    granted = APPROVAL_GRANTED_STATES.has(status) || status === APPROVAL_CONSUMED_STATE
      || (status === null && [record.approver_id, record.approved_at]
        .every((member) => typeof member === 'string' && member.length > 0));
    if (required && !granted) missing = 'authorization.signoff_required is set and no approval is recorded';
  }
  // An embedded human signoff states its own decision. One that states none
  // predates the member and records nothing.
  for (const signoff of [payload.signoff, claim.signoff]) {
    const context = isRecord(signoff) ? signoff.context : null;
    if (!isRecord(context) || !Object.hasOwn(context, 'decision')) continue;
    if (context.decision !== 'approved') {
      return { reason: 'assurance_decision_not_approved', detail: 'the embedded signoff records a decision other than "approved"' };
    }
    granted = true;
  }
  if (!missing && claim.outcome === 'allow_with_signoff' && !granted) {
    missing = 'the outcome is "allow_with_signoff" and the payload records no approval';
  }
  return missing && allowUnrecordedApproval !== true ? { reason: 'approval_not_recorded', detail: missing } : null;
}

/**
 * Read the `audience` a relying party set: the value that names it in receipts, or
 * a list of the values it accepts. Leaving it out returns null.
 *
 * Anything but a non-empty string, or a non-empty list of them, throws here, when
 * the guard is built (`audience_option_invalid`). An empty value would otherwise
 * look like a setting and match nothing. The result is a copy: changing the
 * caller's list later changes no guard.
 */
export function pinnedAudience(options: unknown, caller: string): readonly string[] | null {
  const value = options !== null && typeof options === 'object'
    ? (options as { audience?: unknown }).audience
    : undefined;
  if (value === undefined || value === null) return null;
  const values: unknown[] = Array.isArray(value) ? [...value] : [value];
  if (values.length === 0 || values.some((entry) => typeof entry !== 'string' || entry.trim() === '')) {
    throw Object.assign(new TypeError(
      `${caller}: audience_option_invalid: audience must be a non-empty string or a non-empty list of them`,
    ), { code: 'audience_option_invalid' });
  }
  return Object.freeze(values as string[]);
}

/**
 * Why this signed payload is not for the relying party that set `audience`, or null.
 *
 * A signature says who issued a receipt, not for whom. One issuer key can serve
 * many relying parties, so an issuer that does names the one it means in the signed
 * member `audience` (docs/trust-receipt-spec.md, section 2). Such a receipt counts
 * only where exactly that value was set: `audience_mismatch` otherwise, and
 * `audience_unpinned` where none was set. A payload that names no audience is
 * refused as `audience_missing` once one was set, and is accepted otherwise.
 *
 * Values are compared whole and unchanged. A member that is not a string names
 * nobody this can recognize, so it never matches.
 *
 * Exported for custom verifiers. Call it only on a payload whose issuer signature
 * has been verified.
 */
export function receiptAudienceRefusal(
  payload: unknown,
  audience?: string | readonly string[] | null,
): { reason: string; detail: string } | null {
  let accepted: readonly string[] | null;
  try {
    accepted = pinnedAudience({ audience }, 'receiptAudienceRefusal');
  } catch {
    return { reason: 'audience_option_invalid', detail: 'the audience option names nobody' };
  }
  const named: unknown = payload !== null && typeof payload === 'object'
    ? (payload as JsonObject).audience
    : undefined;
  if (named === undefined) {
    return accepted
      ? { reason: 'audience_missing', detail: 'the receipt does not say for whom it is' }
      : null;
  }
  if (!accepted) {
    return { reason: 'audience_unpinned', detail: 'the receipt says for whom it is, and no audience is set here to compare it with' };
  }
  return typeof named === 'string' && accepted.includes(named)
    ? null
    : { reason: 'audience_mismatch', detail: `the receipt is for ${typeof named === 'string' ? `"${named}"` : JSON.stringify(named)}` };
}

export function approvalActionHash(action: unknown): string {
  return `sha256:${crypto.createHash('sha256').update(canonicalizeApprovalAction(action), 'utf8').digest('hex')}`;
}

export function validateApprovalAuthorization(input: unknown):
  { ok: true; value: { authorization_endpoint: string; flow: typeof EP_APPROVAL_FLOW } }
  | { ok: false; reason: string } {
  if (!isPlainObject(input) || !exactKeys(input, ['authorization_endpoint', 'flow'])) {
    return { ok: false, reason: 'authorization_not_closed' };
  }
  if (input.flow !== EP_APPROVAL_FLOW) return { ok: false, reason: 'unsupported_approval_flow' };
  if (typeof input.authorization_endpoint !== 'string') {
    return { ok: false, reason: 'authorization_endpoint_invalid' };
  }
  let endpoint: URL;
  try {
    endpoint = new URL(input.authorization_endpoint);
  } catch {
    return { ok: false, reason: 'authorization_endpoint_invalid' };
  }
  if (endpoint.protocol !== 'https:'
      || endpoint.username
      || endpoint.password
      || endpoint.hash
      || endpoint.search
      || endpoint.origin === 'null') {
    return { ok: false, reason: 'authorization_endpoint_unsafe' };
  }
  return {
    ok: true,
    value: {
      authorization_endpoint: endpoint.toString(),
      flow: EP_APPROVAL_FLOW,
    },
  };
}

function requirePinnedAuthorization(
  discovered: unknown,
  trusted: unknown,
): { authorization_endpoint: string; flow: typeof EP_APPROVAL_FLOW } {
  const candidate = validateApprovalAuthorization(discovered);
  const pin = validateApprovalAuthorization(trusted);
  if (!candidate.ok || !pin.ok
      || candidate.value.authorization_endpoint !== pin.value.authorization_endpoint
      || candidate.value.flow !== pin.value.flow) {
    // Discovery tells the client where a service would like it to POST. It is
    // never a trust root. The endpoint and flow must match configuration the
    // relying client obtained out of band before any network I/O occurs.
    throw new Error('authorization_endpoint_not_pinned');
  }
  return candidate.value;
}

async function resolveRequesterAuthorization(input: RequesterAuthorization | undefined): Promise<string> {
  // Credentials are injected by the requester from its own secret store. They
  // are never read from a challenge, manifest, authorization descriptor, or
  // response, and callers cannot add arbitrary request headers.
  const value = typeof input === 'function' ? await input() : input;
  if (typeof value !== 'string' || !REQUESTER_BEARER.test(value)) {
    throw new Error('requester_authorization_invalid');
  }
  return value;
}

export function validateRequiredFields(input: unknown):
  { ok: true; value: string[] } | { ok: false; reason: string } {
  if (!Array.isArray(input) || input.length === 0 || input.length > 64) {
    return { ok: false, reason: 'required_fields_invalid' };
  }
  if (input.some((field) => typeof field !== 'string' || !FIELD_PATTERN.test(field))) {
    return { ok: false, reason: 'required_fields_invalid' };
  }
  if (new Set(input).size !== input.length) return { ok: false, reason: 'required_fields_duplicate' };
  return { ok: true, value: [...input] };
}

export function validateCaidSelector(input: unknown):
  { ok: true; value: { field: string } } | { ok: false; reason: string } {
  if (!isPlainObject(input) || !exactKeys(input, ['field'])
      || typeof input.field !== 'string' || !FIELD_PATTERN.test(input.field)) {
    return { ok: false, reason: 'caid_selector_invalid' };
  }
  return { ok: true, value: { field: input.field } };
}

/**
 * Take from a challenge what has to be approved. It is the `required` object of the
 * answer 428, as it came, or its four binding members alone. An answer writes null for
 * what the service did not set. A member under another name than those an answer has is
 * refused: nobody can say what it would have asked for. So is an answer that names
 * another endpoint than the pinned one, also when the caller did not follow it.
 */
function validateChallenge(input: unknown, trustedAuthorization: unknown): JsonObject {
  if (!isPlainObject(input)) throw new Error('challenge_invalid');
  if (Reflect.ownKeys(input).some((key) => !CHALLENGE_MEMBERS.has(key))) throw new Error('challenge_not_closed');
  const { action, required_fields: requiredFields } = input;
  const actionHash: unknown = input.action_hash ?? undefined;
  const caidSelector: unknown = input.caid_selector ?? undefined;
  const authorization: unknown = input.authorization ?? undefined;
  if (authorization !== undefined) requirePinnedAuthorization(authorization, trustedAuthorization);
  if (typeof action !== 'string' || !action) throw new Error('challenge_action_invalid');
  if (actionHash !== undefined && (typeof actionHash !== 'string' || !SHA256_PATTERN.test(actionHash))) {
    throw new Error('challenge_action_hash_invalid');
  }
  const fields = validateRequiredFields(requiredFields);
  if (!fields.ok) throw new Error('reason' in fields ? fields.reason : 'required_fields_invalid');
  let selector: { field: string } | undefined;
  if (caidSelector !== undefined) {
    const checked = validateCaidSelector(caidSelector);
    if (!checked.ok) throw new Error('reason' in checked ? checked.reason : 'caid_selector_invalid');
    selector = checked.value;
  }
  return {
    action,
    ...(actionHash === undefined ? {} : { action_hash: actionHash }),
    required_fields: fields.value,
    ...(selector ? { caid_selector: selector } : {}),
  };
}

/**
 * Bind the challenge to the exact action. The digest is always computed from the action,
 * because an authorization service compares it with its own. A digest that the challenge
 * names has to be the same one.
 */
function bindChallengedAction(action: unknown, challenge: JsonObject): { challenge: JsonObject; action: JsonObject } {
  if (!isPlainObject(action)) throw new Error('action_invalid');
  for (const field of challenge.required_fields) {
    const descriptor = Object.getOwnPropertyDescriptor(action, field);
    if (!descriptor || !('value' in descriptor) || descriptor.value === undefined) {
      throw new Error(`required_field_missing:${field}`);
    }
  }
  const actionType = Object.getOwnPropertyDescriptor(action, 'action_type');
  if (!actionType || !('value' in actionType) || actionType.value !== challenge.action) {
    throw new Error('action_type_mismatch');
  }
  const actionHash = approvalActionHash(action);
  if (challenge.action_hash !== undefined && actionHash !== challenge.action_hash) {
    throw new Error('action_hash_mismatch');
  }
  const caidField = challenge.caid_selector?.field;
  if (caidField && (!Object.hasOwn(action, caidField) || !CAID_PATTERN.test(action[caidField]))) {
    throw new Error(`caid_binding_invalid:${caidField}`);
  }
  return {
    challenge: { ...challenge, action_hash: actionHash },
    action: JSON.parse(JSON.stringify(action)),
  };
}

async function readBoundedJson(response: Response, type = /application\/json/i): Promise<JsonObject> {
  if (!type.test(response.headers.get('content-type') || '')) throw new Error('approval_response_not_json');
  const advertised = Number(response.headers.get('content-length'));
  if (Number.isFinite(advertised) && advertised > MAX_APPROVAL_RESPONSE_BYTES) {
    throw new Error('approval_response_too_large');
  }
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > MAX_APPROVAL_RESPONSE_BYTES) {
    throw new Error('approval_response_too_large');
  }
  if (!strictJsonGate(text).ok) throw new Error('approval_response_invalid_json');
  const parsed = JSON.parse(text);
  if (!isPlainObject(parsed)) throw new Error('approval_response_invalid');
  return parsed;
}

/**
 * What went wrong, with the service's own word for it where it gives one:
 * `approval_request_failed:403:approval_request_permission_required`. Only the `code` of a
 * problem answer is taken, and only if it is a plain name. It explains a refusal and
 * decides nothing.
 */
async function serviceRefusal(failure: string, response: Response): Promise<Error> {
  let code = '';
  try {
    const problem = await readBoundedJson(response, /application\/(?:problem\+)?json/i);
    if (typeof problem.code === 'string' && REFUSAL_CODE.test(problem.code)) code = `:${problem.code}`;
  } catch { /* The status says that it failed. */ }
  return new Error(`${failure}:${response.status}${code}`);
}

function validateRequestId(value: unknown): asserts value is string {
  if (typeof value !== 'string' || !APPROVAL_REQUEST_ID_PATTERN.test(value)) {
    throw new Error('approval_request_id_invalid');
  }
}

function validateStatus(value: unknown): asserts value is typeof APPROVAL_STATUSES[number] {
  if (typeof value !== 'string' || !(APPROVAL_STATUSES as readonly string[]).includes(value)) {
    throw new Error('approval_status_invalid');
  }
}

function assertReceiptState(body: JsonObject): void {
  if (body.status === 'approved') {
    if (!isPlainObject(body.receipt) || body.receipt['@version'] !== 'EP-RECEIPT-v1') {
      throw new Error('approved_receipt_missing');
    }
  } else if (body.receipt !== undefined) {
    throw new Error('receipt_on_nonapproved_status');
  }
  if (body.status === 'indeterminate') {
    if (!isPlainObject(body.reconciliation)
        || !exactKeys(body.reconciliation, ['retry_safe', 'state'])
        || body.reconciliation.state !== 'required'
        || body.reconciliation.retry_safe !== false) {
      throw new Error('approval_reconciliation_invalid');
    }
  } else if (body.reconciliation !== undefined) {
    throw new Error('approval_reconciliation_invalid');
  }
}

/**
 * Ask the pinned authorization service for a human approval of exactly this action.
 *
 * `challenge` is the `required` object of the answer 428, as it came. `action`,
 * `action_hash`, `required_fields` and `caid_selector` are taken from it. When it names no
 * digest, the digest is computed from `action`. When it names one that does not fit
 * `action`, nothing is sent (`action_hash_mismatch`). A member under a name that no answer
 * has is refused (`challenge_not_closed`).
 *
 * When the service refuses, the error is `approval_request_failed:<status>:<code>`, with the
 * service's own code, for example `approval_request_failed:422:second_approver_required`.
 */
export async function beginReceiptApproval({
  authorization,
  trustedAuthorization,
  challenge,
  action,
  approver_id,
  idempotency_key,
  requesterAuthorization,
  fetchImpl = fetch,
}: {
  authorization: unknown;
  trustedAuthorization: unknown;
  challenge: unknown;
  action: unknown;
  approver_id: string;
  idempotency_key: string;
  requesterAuthorization: RequesterAuthorization;
  fetchImpl?: FetchLike;
}): Promise<JsonObject> {
  const auth = requirePinnedAuthorization(authorization, trustedAuthorization);
  const bound = bindChallengedAction(action, validateChallenge(challenge, trustedAuthorization));
  if (typeof approver_id !== 'string' || !/^[A-Za-z0-9:_.@-]{3,128}$/.test(approver_id)) {
    throw new Error('approver_id_invalid');
  }
  if (typeof idempotency_key !== 'string' || !APPROVAL_IDEMPOTENCY_KEY_PATTERN.test(idempotency_key)) {
    throw new Error('idempotency_key_invalid');
  }
  const requesterBearer = await resolveRequesterAuthorization(requesterAuthorization);

  const response = await fetchImpl(auth.authorization_endpoint, {
    method: 'POST',
    redirect: 'error',
    headers: {
      accept: 'application/json',
      authorization: requesterBearer,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      flow: EP_APPROVAL_FLOW,
      challenge: bound.challenge,
      action: bound.action,
      approver_id,
      idempotency_key,
    }),
  });
  if (response.status !== 201 && response.status !== 202) {
    throw await serviceRefusal('approval_request_failed', response);
  }
  const body = await readBoundedJson(response);
  validateRequestId(body.request_id);
  const expectedStatus = response.status === 201 ? 'pending' : 'indeterminate';
  if (body.status !== expectedStatus) throw new Error('approval_initial_status_invalid');
  if (typeof body.poll_token !== 'string' || !APPROVAL_POLL_TOKEN_PATTERN.test(body.poll_token)) {
    throw new Error('approval_poll_token_invalid');
  }
  if (typeof body.expires_at !== 'string' || !Number.isFinite(Date.parse(body.expires_at))) {
    throw new Error('approval_expiry_invalid');
  }
  if (body.status === 'pending') {
    let approvalUrl: URL;
    try {
      approvalUrl = new URL(body.approval_url);
    } catch {
      throw new Error('approval_url_invalid');
    }
    if (approvalUrl.protocol !== 'https:' || approvalUrl.origin !== new URL(auth.authorization_endpoint).origin
        || approvalUrl.username || approvalUrl.password || approvalUrl.hash) {
      throw new Error('approval_url_origin_mismatch');
    }
  } else if (body.approval_url !== undefined) {
    throw new Error('approval_url_on_indeterminate_status');
  }
  assertReceiptState(body);
  return body;
}

export async function pollReceiptApproval({
  authorization,
  trustedAuthorization,
  request_id,
  poll_token,
  fetchImpl = fetch,
}: {
  authorization: unknown;
  trustedAuthorization: unknown;
  request_id: string;
  poll_token: string;
  fetchImpl?: FetchLike;
}): Promise<JsonObject> {
  const auth = requirePinnedAuthorization(authorization, trustedAuthorization);
  validateRequestId(request_id);
  if (typeof poll_token !== 'string' || !APPROVAL_POLL_TOKEN_PATTERN.test(poll_token)) {
    throw new Error('approval_poll_token_invalid');
  }
  const endpoint = new URL(auth.authorization_endpoint);
  endpoint.pathname = `${endpoint.pathname.replace(/\/$/, '')}/${encodeURIComponent(request_id)}`;
  const response = await fetchImpl(endpoint.toString(), {
    method: 'GET',
    redirect: 'error',
    headers: {
      accept: 'application/json',
      authorization: `EP-Approval ${poll_token}`,
    },
  });
  if (!response.ok) throw await serviceRefusal('approval_poll_failed', response);
  const body = await readBoundedJson(response);
  validateRequestId(body.request_id);
  if (body.request_id !== request_id) throw new Error('approval_request_id_mismatch');
  validateStatus(body.status);
  assertReceiptState(body);
  return body;
}
