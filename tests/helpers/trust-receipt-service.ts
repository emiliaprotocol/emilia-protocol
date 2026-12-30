// SPDX-License-Identifier: Apache-2.0
/**
 * The hosted Trust Receipt service on a local port, for tests that put a real client
 * in front of it. The route handlers, the approver's page, the API-key check with its
 * permission floor, the write guard and the WebAuthn verifier run as they ship. The
 * passkey is software.
 *
 * Only the database is a stand-in. It keeps its tables in memory, with the uniqueness
 * rules and the refusals of the migrations that these routes rely on. The handshake
 * routes run here as well. Their test adds the tables and functions they need.
 */
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { renderToStaticMarkup } from 'react-dom/server';
import { vi } from 'vitest';
import { getRpConfig } from '../../lib/webauthn.js';
import { createSoftAuthenticator } from './soft-webauthn-authenticator.js';

type Row = Record<string, any>;
type Answer = { data: any; error: any; count?: number };

process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://db.example';
process.env.SUPABASE_SERVICE_ROLE_KEY = 'test-only';

// ── The database ────────────────────────────────────────────────────────────

export const tables: Record<string, Row[]> = {
  api_keys: [], approver_credentials: [], audit_events: [], authorities: [], authority_registry_epoch: [],
  org_quorum_policies: [], scim_provisioning_tokens: [], signoff_metrics: [], webauthn_challenges: [],
};
const now = () => new Date().toISOString();
const refuse = (message: string, code = '28000'): Answer => ({ data: null, error: { message, code } });

/** What may happen only once: migrations 086, 107 and 20260719124500. */
const ONCE: Record<string, (event: Row) => string> = {
  'guard.signoff.requested': (event) => `requested ${event.target_id} ${event.after_state.quorum?.approver_id ?? ''}`,
  'guard.signoff.approved': (event) => `decided ${event.after_state.signoff_id}`,
  'guard.signoff.rejected': (event) => `decided ${event.after_state.signoff_id}`,
  'guard.trust_receipt.consumed': (event) => `consumed ${event.target_id}`,
  'guard.trust_receipt.executed': (event) => `executed ${event.target_id}`,
};
const onceKey = (event: Row) => ONCE[event.event_type]?.(event);

export function add(table: string, ...rows: Row[]): Answer {
  const taken = new Set(tables[table].flatMap((row) => [row.id, onceKey(row)]));
  if (rows.flatMap((row) => [row.id, onceKey(row)]).some((key) => key && taken.has(key))) return refuse('duplicate key value', '23505');
  tables[table].push(...rows.map((row) => ({ id: crypto.randomUUID(), created_at: now(), ...structuredClone(row) })));
  return { data: null, error: null };
}

/** `after_state->>signoff_id` reads a member of a JSON column. */
function read(row: Row, column: string): any {
  const [field, member] = column.split('->>');
  return (member ? row[field]?.[member] : row[field]) ?? null;
}

/** The part of the Supabase query builder these routes use. Anything else throws. */
class Query implements PromiseLike<Answer> {
  private columns: string[] = [];
  private readonly filters: ((row: Row) => boolean)[] = [];
  private by: { column: string; ascending: boolean } | null = null;
  private most = Infinity;
  private patch: Row = {};
  private write: (() => Answer) | null = null;
  constructor(private readonly table: string) {
    if (!tables[table]) throw new Error(`the test database has no table "${table}"`);
  }

  select(columns: string) { this.columns = columns.split(',').map((column) => column.trim()); return this; }
  eq(column: string, value: unknown) { this.filters.push((row) => read(row, column) === value); return this; }
  neq(column: string, value: unknown) { this.filters.push((row) => read(row, column) !== value); return this; }
  gte(column: string, value: string) { this.filters.push((row) => read(row, column) >= value); return this; }
  is(column: string, value: null) { return this.eq(column, value); }
  in(column: string, values: unknown[]) { this.filters.push((row) => values.includes(read(row, column))); return this; }
  order(column: string, { ascending = true } = {}) { this.by = { column, ascending }; return this; }
  limit(most: number) { this.most = most; return this; }
  update(patch: Row) { this.patch = patch; return this; }
  insert(rows: Row | Row[]) { this.write = () => add(this.table, ...[rows].flat()); return this; }
  upsert(row: Row, { onConflict, ignoreDuplicates = false }: { onConflict: string; ignoreDuplicates?: boolean }) {
    this.write = () => {
      const found = tables[this.table].find((other) => other[onConflict] === row[onConflict]);
      if (!found) return add(this.table, row);
      if (!ignoreDuplicates) Object.assign(found, row);
      return { data: null, error: null };
    };
    return this;
  }

  private run(): Answer {
    if (this.write) return this.write();
    const rows = tables[this.table].filter((row) => this.filters.every((passes) => passes(row)));
    for (const row of rows) Object.assign(row, this.patch);
    if (this.by) {
      const { column, ascending } = this.by;
      rows.sort((a, b) => String(read(a, column)).localeCompare(String(read(b, column))) * (ascending ? 1 : -1));
    }
    const data = rows.slice(0, this.most).map((row) => (this.columns[0] === '*' ? row
      : Object.fromEntries(this.columns.map((column) => [column, read(row, column)]))));
    return { data: structuredClone(data), error: null, count: rows.length };
  }
  async maybeSingle() { const { data, error } = this.run(); return { data: data?.[0] ?? null, error }; }
  async single() { return this.maybeSingle(); }
  then(ok: any, bad?: any): any { return Promise.resolve().then(() => this.run()).then(ok, bad); }
}

/** The database functions, with the refusals a client's request can lead to. */
export const functions: Record<string, (args: Row) => Answer> = {
  resolve_authenticated_actor({ p_key_hash }) {
    const key = tables.api_keys.find((row) => row.key_hash === p_key_hash);
    return { data: key ?? { error: 'auth_failed', reason: 'key_not_found' }, error: null };
  },
  complete_webauthn_registration_atomic({ p_challenge_id, p_organization_id, p_approver_id, p_credential }) {
    tables.webauthn_challenges.find((row) => row.id === p_challenge_id)!.consumed_at = now();
    add('approver_credentials', { ...p_credential, organization_id: p_organization_id, approver_id: p_approver_id, valid_from: now() });
    return { data: { credential_id: p_credential.credential_id }, error: null };
  },
  consume_signoff_approval_velocity: () => ({ data: { ok: true }, error: null }),
  consume_trust_receipt_authorized(args) {
    if (!/^[a-f0-9]{64}$/.test(args.p_action_hash)) return refuse('invalid_trust_receipt_consume', '22023');
    const receipt = tables.audit_events.find((event) => event.target_id === args.p_receipt_id)!.after_state;
    if (receipt.action_hash !== args.p_action_hash) return refuse('trust_receipt_consume_mismatch');
    if (args.p_registry_bindings.length !== Number(receipt.signoff_required)) return refuse('trust_receipt_registry_facts_invalid');
    const consumed_at = now();
    const { error } = add('audit_events', {
      event_type: 'guard.trust_receipt.consumed', actor_id: args.p_actor_id, actor_type: 'system', target_type: 'trust_receipt',
      target_id: args.p_receipt_id, action: 'consume', after_state: { consumed_at, consumed_by_system: args.p_executing_system },
    });
    return error ? refuse('trust_receipt_already_consumed', '23505') : { data: { consumed_at }, error: null };
  },
};

vi.mock('@supabase/supabase-js', () => ({
  createClient: () => ({
    from: (table: string) => new Query(table),
    rpc: async (name: string, args: Row) => functions[name](args),
  }),
}));

// ── The service ─────────────────────────────────────────────────────────────

/** Next.js writes the varying part of a path `[like this]`. */
const routes = Object.entries(import.meta.glob<Record<string, any>>('../../app/api/{handshake,handshake-policies,v1/approvers,v1/signoffs,v1/trust-receipts}/**/route.ts'))
  .map(([file, load]) => ({
    load,
    path: new RegExp(`^${file.slice('../../app'.length, -'/route.ts'.length).replace(/\[(\w+)\]/g, '(?<$1>[^/]+)')}$`),
  }));

/** The approver's page: app/signoff/[signoffId]. */
async function openPage(signoffId: string): Promise<Response> {
  const { default: SignoffPage } = await import('../../app/signoff/[signoffId]/page');
  const html = renderToStaticMarkup(await SignoffPage({ params: Promise.resolve({ signoffId }) }));
  return new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

async function handle(request: Request): Promise<Response> {
  const { pathname } = new URL(request.url);
  const signoffId = /^\/signoff\/([^/]+)$/.exec(pathname)?.[1];
  if (signoffId) return openPage(signoffId);
  for (const { path, load } of routes) {
    const found = path.exec(pathname);
    const handler = found && (await load())[request.method];
    if (handler) return handler(request, { params: Promise.resolve({ ...found.groups }) });
  }
  return Response.json({ detail: `no route ${request.method} ${pathname}` }, { status: 404 });
}

/** One request of a client, and what the route handler answered. */
export interface Exchange { request: string; sent: Row | null; status: number; answer: Row }

export async function startService() {
  const exchanges: Exchange[] = [];
  const server = http.createServer(async (incoming, outgoing) => {
    let body = '';
    for await (const chunk of incoming.setEncoding('utf8')) body += chunk;
    const response = await handle(new Request(`https://www.emiliaprotocol.ai${incoming.url}`, {
      method: incoming.method, headers: incoming.headers as Record<string, string>, body: body || undefined,
    }));
    const text = await response.text();
    if (incoming.url!.startsWith('/api/')) {
      exchanges.push({ request: `${incoming.method} ${incoming.url}`, sent: body ? JSON.parse(body) : null, status: response.status, answer: JSON.parse(text) });
    }
    outgoing.writeHead(response.status, Object.fromEntries(response.headers)).end(text);
  });
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    exchanges,
    stop() { server.close(); server.closeAllConnections(); },
  };
}

/** What a browser sends: the administrator who enrolls, the approver who decides. */
async function browse(path: string, body: Row, key?: string): Promise<Row> {
  const response = await handle(new Request(`https://www.emiliaprotocol.ai${path}`, {
    method: 'POST', body: JSON.stringify(body), headers: key ? { authorization: `Bearer ${key}` } : {},
  }));
  const answer = await response.json();
  if (!response.ok) throw new Error(`${path}: ${response.status} ${answer.detail}`);
  return answer;
}

/** An organization with an agent that holds an API key, and an approver with a passkey. */
export async function signUp(approverId: string) {
  const organizationId = `org-${crypto.randomUUID()}`;
  const agentId = `agent-${crypto.randomUUID()}`;
  const issueKey = (entityId: string, ...permissions: string[]) => {
    const key = `ep_live_${crypto.randomBytes(32).toString('hex')}`;
    add('api_keys', { key_hash: crypto.createHash('sha256').update(key).digest('hex'), permissions, entity: { entity_id: entityId, organization_id: organizationId } });
    return key;
  };
  add('authority_registry_epoch', { organization_id: organizationId, epoch: 1 });
  for (const [subject_ref, subject_type] of [[agentId, 'agent'], [approverId, 'human_approver']]) {
    add('authorities', { authority_id: crypto.randomUUID(), organization_id: organizationId, subject_ref, subject_type, role: 'treasury', assurance_class: 'A', status: 'active' });
  }

  // An administrator enrolls the approver on the approver's own device: /approvers/enroll.
  const passkey = createSoftAuthenticator();
  const { rpID: rpId, origin } = getRpConfig();
  const administrator = issueKey(`administrator-of-${organizationId}`, 'approver.enroll');
  const { options } = await browse('/api/v1/approvers/webauthn/register-options', { approver_id: approverId }, administrator);
  await browse('/api/v1/approvers/webauthn/register-verify', {
    approver_id: approverId, attestation: passkey.register({ challenge: options.challenge, rpId, origin }),
  }, administrator);

  return {
    organizationId,
    agentId,
    apiKey: issueKey(agentId, 'read', 'write'),
    approverApiKey: () => issueKey(approverId, 'read', 'write'),
    /** The approver opens the link, reads for five seconds, types the phrase and uses the passkey. */
    async decide(link: string, decision: 'approved' | 'rejected') {
      const page = await (await fetch(link)).text();
      const confirmation_phrase = /AUTHORIZE [A-Z0-9 ]+/.exec(page)![0];
      const signoffId = link.split('/').at(-1)!;
      const opened = tables.signoff_metrics.find((row) => row.signoff_id === signoffId)!;
      opened.rendered_at = new Date(Date.parse(opened.rendered_at) - 5_000).toISOString();
      const signing = await browse(`/api/v1/signoffs/${signoffId}/webauthn-options`, { approver_id: approverId, decision, confirmation_phrase });
      await browse(`/api/v1/signoffs/${signoffId}/approve-webauthn`, {
        approver_id: approverId, decision, assertion: passkey.assert({ challenge: signing.options.challenge, rpId, origin }),
      });
    },
  };
}
