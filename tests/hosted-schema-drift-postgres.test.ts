// SPDX-License-Identifier: Apache-2.0
//
// A database built from the migrations must do what the hosted one does. Uses
// the real migration files for the tables and functions.
import { randomBytes, randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';

import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const DIRECTORY = new URL('../supabase/migrations/', import.meta.url);
const FILES = readdirSync(DIRECTORY);

function migration(version: string): string {
  const file = FILES.find((name) => name.startsWith(`${version}_`));
  if (!file) throw new Error(`no migration ${version}`);
  return readFileSync(new URL(file, DIRECTORY), 'utf8');
}

// Events, handshakes and signoffs, up to the last version of each function.
const BEFORE = [
  '032', '035', '037', '038', '039', '040', '041', '042', '044', '045', '046', '047',
  '049', '060', '062', '065', '066', '069', '071', '081', '083',
];
const DRIFT = migration('20261230060000');
const REASON_CODES = migration('20261230070000');
// As the hosted database reported it on 2026-12-30.
const HOSTED_CONSTRAINT = "CHECK ((aggregate_type = ANY (ARRAY['receipt'::text, 'commit'::text, "
  + "'dispute'::text, 'report'::text, 'delegation'::text, 'entity'::text, "
  + "'handshake'::text, 'signoff'::text])))";

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
const DATABASE = `ep_schema_drift_${randomBytes(6).toString('hex')}_test`;
const server = {
  host: process.env.PGHOST ?? 'localhost',
  port: Number.parseInt(process.env.PGPORT ?? '5433', 10),
  user: process.env.PGUSER ?? 'ep_test',
  password: process.env.PGPASSWORD ?? 'ep_test',
};

let admin: pg.Client;
let database: pg.Client;

async function record(aggregateType: string): Promise<void> {
  await database.query(
    `INSERT INTO protocol_events (aggregate_type, aggregate_id, command_type, payload_json, payload_hash)
     VALUES ($1, 'test', 'test', '{}', '')`,
    [aggregateType],
  );
}

async function constraint(): Promise<{ oid: number; definition: string }> {
  const result = await database.query(
    `SELECT oid, pg_catalog.pg_get_constraintdef(oid) AS definition
       FROM pg_catalog.pg_constraint WHERE conname = 'protocol_events_aggregate_type_check'`,
  );
  expect(result.rows).toHaveLength(1);
  return result.rows[0];
}

/** A handshake, and the call lib/handshake/verify.ts makes to finish it. */
async function verifyHandshake(reasonCodes: string[]) {
  const created = await database.query(
    `INSERT INTO handshakes (mode, policy_id, status)
     VALUES ('mutual', $1, 'initiated') RETURNING handshake_id`,
    [randomUUID()],
  );
  const id = created.rows[0].handshake_id;
  const result = await database.query(
    `SELECT verify_handshake_writes(
       p_handshake_id => $1, p_outcome => 'rejected', p_reason_codes => $2::jsonb,
       p_assurance_achieved => NULL, p_policy_version => '1', p_binding_hash => NULL,
       p_policy_hash => NULL, p_new_status => 'rejected', p_actor_id => 'test',
       p_actor_entity_ref => 'test', p_event_type => 'handshake_rejected',
       p_event_detail => '{}', p_party_updates => '[]', p_consume_binding => FALSE
     ) AS answer`,
    [id, JSON.stringify(reasonCodes)],
  );
  const stored = await database.query(
    'SELECT outcome, reason_codes FROM handshake_results WHERE handshake_id = $1',
    [id],
  );
  return { answer: result.rows[0].answer, stored: stored.rows[0] };
}

async function verificationFunction() {
  const result = await database.query(
    `SELECT proowner, proacl::text, prosecdef, proconfig FROM pg_catalog.pg_proc
      WHERE oid = 'public.verify_handshake_writes'::regproc`,
  );
  return result.rows[0];
}

suite('a database built from the migrations', () => {
  beforeAll(async () => {
    admin = new pg.Client({ ...server, database: process.env.PGDATABASE ?? 'ep_test' });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${DATABASE} TEMPLATE template0`);
    database = new pg.Client({ ...server, database: DATABASE });
    await database.connect();
    for (const version of BEFORE) await database.query(migration(version));
  });

  afterAll(async () => {
    await database?.end();
    await admin?.query(`DROP DATABASE IF EXISTS ${DATABASE}`);
    await admin?.end();
  });

  it('records handshake and signoff events', async () => {
    await record('receipt');
    for (const type of ['handshake', 'signoff']) {
      await expect(record(type), type).rejects.toMatchObject({
        code: '23514',
        constraint: 'protocol_events_aggregate_type_check',
      });
    }

    await database.query(DRIFT);

    for (const type of ['receipt', 'handshake', 'signoff']) await record(type);
    await expect(record('unknown')).rejects.toMatchObject({ code: '23514' });
  });

  it('sorts the signoff queue by creation time', async () => {
    for (const table of ['signoff_challenges', 'signoff_attestations']) {
      await database.query(`SELECT * FROM ${table} ORDER BY created_at DESC`);
    }
  });

  it('keeps the hosted constraint as it is', async () => {
    const before = await constraint();
    expect(before.definition).toBe(HOSTED_CONSTRAINT);

    await database.query(DRIFT);

    // A dropped and recreated constraint would have a new oid.
    expect(await constraint()).toEqual(before);
  });

  it('stores the outcome of a handshake verification', async () => {
    await expect(verifyHandshake(['nonce_required'])).rejects.toMatchObject({ code: '42804' });
    await database.query('REVOKE EXECUTE ON FUNCTION verify_handshake_writes FROM PUBLIC');
    const before = await verificationFunction();

    await database.query(REASON_CODES);

    expect(await verificationFunction()).toEqual(before);
    for (const reasonCodes of [['nonce_required', 'policy_hash_mismatch'], []]) {
      expect(await verifyHandshake(reasonCodes)).toEqual({
        answer: expect.objectContaining({ ok: true }),
        stored: { outcome: 'rejected', reason_codes: reasonCodes },
      });
    }
  });
});
