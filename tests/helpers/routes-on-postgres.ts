// SPDX-License-Identifier: Apache-2.0
//
// The real route handlers, library, authentication and database client over a
// PostgreSQL database with every migration. Needs INTEGRATION_POSTGRES=1.
import crypto from 'node:crypto';

import pg from 'pg';
import { vi } from 'vitest';

import { databaseApi } from './database-api';
import { createMigratedDatabase, type MigratedDatabase } from './migrated-database';

vi.mock('@/lib/logger.js', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

let database: MigratedDatabase;
let pool: pg.Pool;

/** Runs one statement as the owner of the database. */
export async function sql(text: string, values: unknown[] = []): Promise<any[]> {
  return (await database.client.query(text, values)).rows;
}

export async function openDatabase(): Promise<void> {
  database = await createMigratedDatabase('99999999999999');
  const { host, port, user, password } = database.client;
  const [{ name }] = await sql('SELECT pg_catalog.current_database() AS name');
  // Several connections, so that requests can meet inside the database.
  pool = new pg.Pool({ host, port, user, password: password ?? undefined, database: name, max: 8, options: '-c role=service_role' });
  vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://database.test');
  vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'test-only');
  vi.stubGlobal('fetch', databaseApi(pool));
}

export async function closeDatabase(): Promise<void> {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  await pool?.end();
  await database?.drop();
}

export interface Caller { id: string; entity_id: string; key: string }

/** An entity with an API key of its own. */
export async function caller(name: string): Promise<Caller> {
  const entity_id = `${name}-${crypto.randomBytes(4).toString('hex')}`;
  const key = `ep_live_${crypto.randomBytes(32).toString('hex')}`;
  const [{ id }] = await sql(
    `INSERT INTO entities (entity_id, owner_id, display_name, entity_type, description)
     VALUES ($1, 'test', $1, 'agent', 'test') RETURNING id`,
    [entity_id],
  );
  await sql(
    `INSERT INTO api_keys (entity_id, key_hash, key_prefix, permissions) VALUES ($1, $2, $3, '["read", "write"]')`,
    [id, crypto.createHash('sha256').update(key).digest('hex'), key.slice(0, 16)],
  );
  return { id, entity_id, key };
}

/** Sends a body to a POST handler. Without a caller, the request carries no key. */
export async function post(
  handler: (request: any, context: any) => Promise<Response>,
  body: unknown,
  from?: Caller,
  params: Record<string, string> = {},
): Promise<{ http: number; [field: string]: any }> {
  const response = await handler(new Request('https://ep.test/', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(from ? { authorization: `Bearer ${from.key}` } : {}) },
    body: JSON.stringify(body),
  }), { params: Promise.resolve(params) });
  return { ...await response.json(), http: response.status };
}

/** The recorded events of one command, oldest first. */
export async function events(command: string, id: string): Promise<any[]> {
  return sql(
    'SELECT * FROM protocol_events WHERE command_type = $1 AND aggregate_id = $2 ORDER BY created_at',
    [command, id],
  );
}
