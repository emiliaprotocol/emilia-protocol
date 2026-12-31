// SPDX-License-Identifier: Apache-2.0
// A stand-in for the database behind the guard and Cloud approval routes, and
// people who approve on it with a software passkey. A test drives the REAL
// routes from creating a receipt to consuming it; only the database, and whom a
// bearer key belongs to, are stood in for.
//
// Nothing here is used outside tests.

import crypto from 'node:crypto';
import { signoffConfirmationPhrase } from '../../lib/signoff/ceremony-policy.js';
import { createSoftAuthenticator } from './soft-webauthn-authenticator.js';

type Row = Record<string, any>;

/** What getRpConfig() resolves to while testing. */
const RP_ID = 'emiliaprotocol.ai';
const ORIGIN = 'https://www.emiliaprotocol.ai';

/** The unique indexes on audit_events (migrations 086 and 20260719124500). */
const UNIQUE_KEYS: ((row: Row) => string | null)[] = [
  (row) => (row.event_type === 'guard.signoff.requested'
    ? `request ${row.target_id} ${row.after_state?.quorum?.approver_id ?? ''}` : null),
  (row) => (['guard.signoff.approved', 'guard.signoff.rejected'].includes(row.event_type)
    ? `decision ${row.after_state?.signoff_id}` : null),
  (row) => (row.event_type === 'guard.trust_receipt.consumed' ? `consume ${row.target_id}` : null),
];

/** `after_state->>signoff_id` as PostgREST reads it. */
const read = (row: Row, path: string) => path.split(/->>?/).reduce<any>((value, key) => value?.[key], row);

export function createMemoryDatabase() {
  const tables: Record<string, Row[]> = {};
  /** Tables that answer with an error, as during an outage. */
  const outages = new Set<string>();
  const table = (name: string) => (tables[name] ??= []);

  function insertInto(name: string, values: Row | Row[]) {
    const rows = [values].flat().map((row) => ({
      id: crypto.randomUUID(), created_at: new Date().toISOString(), ...structuredClone(row),
    }));
    if (name === 'audit_events') {
      // One statement: a conflict on any row stores none of them.
      const taken = new Set(table(name).flatMap((row) => UNIQUE_KEYS.map((key) => key(row)).filter(Boolean)));
      for (const key of rows.flatMap((row) => UNIQUE_KEYS.map((rule) => rule(row)).filter(Boolean))) {
        if (taken.has(key)) return { data: null, error: { code: '23505', message: 'duplicate key value' } };
        taken.add(key);
      }
    }
    table(name).push(...rows);
    return { data: rows, error: null };
  }

  function from(name: string) {
    const filters: ((row: Row) => boolean)[] = [];
    let patch: Row | null = null;
    let single = false;
    let limit = Infinity;
    let order: { path: string; ascending: boolean } | null = null;
    const where = (keep: (row: Row) => boolean) => { filters.push(keep); return query; };
    const run = () => {
      if (outages.has(name)) return { data: null, error: { message: `${name} is unavailable` }, count: null };
      let found = table(name).filter((row) => filters.every((keep) => keep(row)));
      for (const row of patch ? found : []) Object.assign(row, structuredClone(patch));
      if (order) {
        const { path, ascending } = order;
        found = [...found].sort((a, b) => (ascending ? 1 : -1) * String(read(a, path)).localeCompare(String(read(b, path))));
      }
      const data = structuredClone(found.slice(0, limit));
      return { data: single ? data[0] ?? null : data, error: null, count: found.length };
    };
    const query: any = {
      select: () => query,
      eq: (path: string, value: unknown) => where((row) => read(row, path) === value),
      is: (path: string, value: unknown) => where((row) => (read(row, path) ?? null) === value),
      gt: (path: string, value: string) => where((row) => String(read(row, path)) > value),
      gte: (path: string, value: string) => where((row) => read(row, path) != null && String(read(row, path)) >= value),
      lte: (path: string, value: string) => where((row) => read(row, path) != null && String(read(row, path)) <= value),
      in: (path: string, values: unknown[]) => where((row) => values.includes(read(row, path))),
      like: (path: string, pattern: string) => where((row) => String(read(row, path)).startsWith(pattern.replace(/%$/, ''))),
      contains: (path: string, part: Row) => where((row) => (
        Object.entries(part).every(([key, value]) => read(row, path)?.[key] === value)
      )),
      order: (path: string, { ascending = true } = {}) => { order = { path, ascending }; return query; },
      limit: (count: number) => { limit = count; return query; },
      single: () => { single = true; return query; },
      maybeSingle: () => { single = true; return query; },
      update: (values: Row) => { patch = values; return query; },
      insert: async (values: Row | Row[]) => insertInto(name, values),
      upsert: async (values: Row) => insertInto(name, values),
      then: (resolve: any, reject: any) => Promise.resolve().then(run).then(resolve, reject),
    };
    return query;
  }

  /** consume_trust_receipt_authorized, as far as the routes depend on it. */
  function consume(args: Row) {
    const created = table('audit_events').find((row) => (
      row.target_id === args.p_receipt_id && row.event_type === 'guard.trust_receipt.created'
    ))?.after_state;
    const bindings: Row[] = args.p_registry_bindings;
    const live = (row: Row | undefined) => row && row.revoked_at === null;
    const valid = bindings.every(({ authority_id: authority, credential_id: credential }) => (
      live(table('authorities').find((row) => row.authority_id === authority))
      && live(table('approver_credentials').find((row) => row.credential_id === credential))
    ));
    const needed = created?.quorum_policy ? created.quorum_policy.required : Number(created?.signoff_required);
    if (!valid || bindings.length < needed || new Set(bindings.map((row) => row.approver_id)).size !== bindings.length) {
      return { data: null, error: { code: '28000', message: 'trust_receipt_registry_facts_invalid' } };
    }
    const consumedAt = new Date().toISOString();
    const { error } = insertInto('audit_events', {
      event_type: 'guard.trust_receipt.consumed',
      actor_id: args.p_actor_id,
      target_type: 'trust_receipt',
      target_id: args.p_receipt_id,
      after_state: {
        receipt_status: 'consumed',
        consumed_at: consumedAt,
        consumed_by_system: args.p_executing_system,
        execution_reference_id: args.p_execution_reference_id,
        action_hash: args.p_action_hash,
        authority: args.p_authority_facts,
      },
    });
    return error ? { data: null, error } : { data: { consumed_at: consumedAt }, error: null };
  }

  /** The functions of lib/approval-acquisition/store.ts, as far as a new request that succeeds needs them. */
  function acquisition(name: string, args: Row) {
    const requests = table('approval_acquisition_requests');
    const values = Object.fromEntries(Object.entries(args).map(([key, value]) => [key.replace(/^p_/, ''), value]));
    if (name === 'reserve_approval_acquisition_request') {
      insertInto('approval_acquisition_requests', { ...values, status: 'initializing', reconciliation_state: 'not_required' });
      return { data: { outcome: 'created', request: structuredClone(requests.at(-1)) }, error: null };
    }
    const row = requests.find((entry) => entry.request_id === values.request_id && entry.request_digest === values.request_digest);
    if (row) Object.assign(row, values, { status: name.startsWith('enter_') ? 'invoking' : 'pending' });
    return { data: Boolean(row), error: null };
  }

  /** complete_webauthn_registration_atomic. A passkey counts from now on, whatever start was sent along. */
  function completeRegistration({ p_challenge_id: challengeId, p_organization_id: organization, p_approver_id: approver, p_credential: sent }: Row) {
    const challenge = table('webauthn_challenges').find((row) => row.id === challengeId) as Row;
    if (challenge.consumed_at) return { data: { error: 'challenge_consumed' }, error: null };
    if (table('approver_credentials').some((row) => row.credential_id === sent.credential_id)) return { data: { error: 'credential_exists' }, error: null };
    challenge.consumed_at = new Date().toISOString();
    insertInto('approver_credentials', { ...sent, organization_id: organization, approver_id: approver, valid_from: new Date().toISOString(), valid_to: null, revoked_at: null });
    return { data: { credential_id: sent.credential_id, consumed: true, enrollment_basis: sent.enrollment_basis }, error: null };
  }

  /** resolve_authenticated_actor: whose key this is, and what it may do. */
  function authenticatedActor(keyHash: string) {
    if (outages.has('api_keys')) return { data: null, error: { message: 'api_keys is unavailable' } };
    const key = table('api_keys').find((row) => row.key_hash === keyHash);
    if (!key || key.revoked_at) return { data: { error: 'auth_failed', reason: key ? 'key_revoked' : 'key_not_found' }, error: null };
    const entity = table('entities').find((row) => row.id === key.entity_id);
    if (entity?.status !== 'active') return { data: { error: 'auth_failed', reason: 'entity_inactive' }, error: null };
    return { data: structuredClone({ entity, permissions: key.permissions ?? [], auth_strength: key.auth_strength ?? 'password' }), error: null };
  }

  const client = {
    from,
    rpc: async (name: string, args: Row) => {
      if (name === 'resolve_authenticated_actor') return authenticatedActor(args.p_key_hash);
      if (name === 'complete_webauthn_registration_atomic') return completeRegistration(args);
      if (name === 'consume_signoff_approval_velocity') return { data: { ok: true }, error: null };
      if (name === 'consume_trust_receipt_authorized') return consume(args);
      if (/^(?:reserve|complete)_approval_acquisition_request$|^enter_approval_acquisition_boundary$/.test(name)) {
        return acquisition(name, args);
      }
      return { data: null, error: { message: `no function ${name}` } };
    },
  };
  return {
    client,
    table,
    outages,
    insert: (name: string, values: Row | Row[]) => insertInto(name, values),
    events: (type: string) => table('audit_events').filter((row) => row.event_type === type),
  };
}

export type MemoryDatabase = ReturnType<typeof createMemoryDatabase>;

/** An enrolled approver: a passkey, its registry row and an authority of the organization. */
export function enrollApprover(db: MemoryDatabase, organizationId: string, approverId: string, role = 'approver') {
  const passkey = createSoftAuthenticator();
  const since = { valid_from: '2026-01-01T00:00:00.000Z', valid_to: null, revoked_at: null };
  db.insert('approver_credentials', {
    organization_id: organizationId,
    approver_id: approverId,
    approver_name: approverId,
    enrollment_basis: 'operator_attested',
    credential_id: passkey.credentialId,
    public_key_cose: passkey.cosePublicKeyB64u,
    public_key_spki: passkey.spkiB64u,
    key_class: 'A',
    sign_count: 0,
    transports: ['internal'],
    ...since,
  });
  db.insert('authorities', {
    authority_id: `authority:${approverId}`,
    organization_id: organizationId,
    subject_type: 'human_approver',
    subject_ref: approverId,
    role,
    assurance_class: 'A',
    status: 'active',
    action_scopes: null,
    ...since,
  });
  const row = (name: string, column: string) => db.table(name).find((entry) => entry[column] === approverId) as Row;
  return {
    approverId,
    passkey,
    credential: row('approver_credentials', 'approver_id'),
    authority: row('authorities', 'subject_ref'),
  };
}

export type Approver = ReturnType<typeof enrollApprover>;

type Handler = (request: any, context: any) => Promise<Response>;

/** Decide one signoff with the passkey, through the real routes. */
export async function decideWithPasskey(
  db: MemoryDatabase,
  routes: { options: Handler; decide: Handler },
  { approverId, passkey }: Pick<Approver, 'approverId' | 'passkey'>,
  signoffId: string,
  decision: 'approved' | 'rejected' = 'approved',
): Promise<{ status: number; body: any }> {
  const requested = db.events('guard.signoff.requested').find((row) => row.after_state.signoff_id === signoffId) as Row;
  const created = db.events('guard.trust_receipt.created').find((row) => row.target_id === requested.target_id) as Row;
  // The review page was opened ten seconds ago.
  const opened = { signoff_id: signoffId, rendered_at: new Date(Date.now() - 10_000).toISOString() };
  db.table('signoff_metrics').splice(0, Infinity, opened);

  const post = async (route: Handler, body: Row) => {
    const response = await route(jsonRequest(body), { params: Promise.resolve({ signoffId }) });
    return { status: response.status, body: await response.json() };
  };
  const options = await post(routes.options, {
    approver_id: approverId,
    decision,
    confirmation_phrase: signoffConfirmationPhrase(created.after_state.action_type, created.after_state.action_hash),
  });
  if (options.status !== 200) return options;
  return post(routes.decide, {
    approver_id: approverId,
    decision,
    assertion: passkey.assert({ challenge: options.body.options.challenge, origin: ORIGIN, rpId: RP_ID }),
  });
}

/** A request as a client sends it, with the caller's bearer key if there is one. */
export function jsonRequest(body: unknown, bearer?: string, method = 'POST'): Request {
  return new Request(`${ORIGIN}/api/test`, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
    },
    ...(method === 'GET' ? {} : { body: JSON.stringify(body) }),
  });
}
