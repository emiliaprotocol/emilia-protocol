// SPDX-License-Identifier: Apache-2.0
//
// A database built from the migrations must do what the hosted one does.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createMigratedDatabase, migration, type MigratedDatabase } from './helpers/migrated-database';

const DRIFT = migration('20261230060000');
const REASON_CODES = migration('20261230070000');
// As the hosted database reported it on 2026-12-30.
const HOSTED_CONSTRAINT = "CHECK ((aggregate_type = ANY (ARRAY['receipt'::text, 'commit'::text, "
  + "'dispute'::text, 'report'::text, 'delegation'::text, 'entity'::text, "
  + "'handshake'::text, 'signoff'::text])))";

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
let database: MigratedDatabase;

async function record(aggregateType: string): Promise<void> {
  await database.client.query(
    `INSERT INTO protocol_events (aggregate_type, aggregate_id, command_type, payload_json, payload_hash)
     VALUES ($1, 'test', 'test', '{}', '')`,
    [aggregateType],
  );
}

async function constraint(): Promise<{ oid: number; definition: string }> {
  const result = await database.client.query(
    `SELECT oid, pg_catalog.pg_get_constraintdef(oid) AS definition
       FROM pg_catalog.pg_constraint WHERE conname = 'protocol_events_aggregate_type_check'`,
  );
  expect(result.rows).toHaveLength(1);
  return result.rows[0];
}

/** A handshake, and the call lib/handshake/verify.ts makes to finish it. */
async function verifyHandshake(reasonCodes: string[]) {
  const created = await database.client.query(
    `INSERT INTO handshakes (mode, policy_id_legacy) VALUES ('mutual', 'test') RETURNING handshake_id`,
  );
  const id = created.rows[0].handshake_id;
  const result = await database.client.query(
    `SELECT verify_handshake_writes(
       p_handshake_id => $1, p_outcome => 'rejected', p_reason_codes => $2::jsonb,
       p_assurance_achieved => NULL, p_policy_version => '1', p_binding_hash => NULL,
       p_policy_hash => NULL, p_new_status => 'rejected', p_actor_id => 'test',
       p_actor_entity_ref => 'test', p_event_type => 'handshake_rejected',
       p_event_detail => '{}', p_party_updates => '[]', p_consume_binding => FALSE
     ) AS answer`,
    [id, JSON.stringify(reasonCodes)],
  );
  const stored = await database.client.query(
    'SELECT outcome, reason_codes FROM handshake_results WHERE handshake_id = $1',
    [id],
  );
  return { answer: result.rows[0].answer, stored: stored.rows[0] };
}

async function verificationFunction() {
  const result = await database.client.query(
    `SELECT proowner, proacl::text, prosecdef, proconfig FROM pg_catalog.pg_proc
      WHERE oid = 'public.verify_handshake_writes'::regproc`,
  );
  return result.rows[0];
}

suite('a database built from the migrations', () => {
  beforeAll(async () => {
    database = await createMigratedDatabase('20261230060000');
  });

  afterAll(() => database?.drop());

  it('records handshake and signoff events', async () => {
    await record('receipt');
    for (const type of ['handshake', 'signoff']) {
      await expect(record(type), type).rejects.toMatchObject({
        code: '23514',
        constraint: 'protocol_events_aggregate_type_check',
      });
    }

    await database.client.query(DRIFT);

    for (const type of ['receipt', 'handshake', 'signoff']) await record(type);
    await expect(record('unknown')).rejects.toMatchObject({ code: '23514' });
  });

  it('sorts the signoff queue by creation time', async () => {
    for (const table of ['signoff_challenges', 'signoff_attestations']) {
      await database.client.query(`SELECT * FROM ${table} ORDER BY created_at DESC`);
    }
  });

  it('keeps the hosted constraint as it is', async () => {
    const before = await constraint();
    expect(before.definition).toBe(HOSTED_CONSTRAINT);

    await database.client.query(DRIFT);

    // A dropped and recreated constraint would have a new oid.
    expect(await constraint()).toEqual(before);
  });

  it('lets only the service look up an API key', async () => {
    await database.client.query(DRIFT);
    const { rows } = await database.client.query(
      `SELECT role, pg_catalog.has_function_privilege(role::name, 'public.resolve_authenticated_actor(text)', 'EXECUTE') AS may
         FROM unnest(ARRAY['anon', 'authenticated', 'service_role']) AS role`,
    );
    expect(Object.fromEntries(rows.map((row) => [row.role, row.may])))
      .toEqual({ anon: false, authenticated: false, service_role: true });
  });

  it('stores the outcome of a handshake verification', async () => {
    await expect(verifyHandshake(['nonce_required'])).rejects.toMatchObject({ code: '42804' });
    await database.client.query('REVOKE EXECUTE ON FUNCTION verify_handshake_writes FROM PUBLIC');
    const before = await verificationFunction();

    await database.client.query(REASON_CODES);

    expect(await verificationFunction()).toEqual(before);
    for (const reasonCodes of [['nonce_required', 'policy_hash_mismatch'], []]) {
      expect(await verifyHandshake(reasonCodes)).toEqual({
        answer: expect.objectContaining({ ok: true }),
        stored: { outcome: 'rejected', reason_codes: reasonCodes },
      });
    }
  });
});
