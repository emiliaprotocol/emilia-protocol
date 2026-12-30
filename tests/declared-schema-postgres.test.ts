// SPDX-License-Identifier: Apache-2.0
//
// 20261230080000 must let the hosted database do what the application asks of
// it, and must leave a database built from the migrations as it is.
import { randomUUID } from 'node:crypto';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createMigratedDatabase, migration, type MigratedDatabase } from './helpers/migrated-database';

const REPAIR = migration('20261230080000');

// How the hosted database differed from the migrations on 2026-12-30, as far as
// the application notices.
const AS_HOSTED = `
  ALTER TABLE receipts DROP COLUMN idempotency_key;
  DROP INDEX IF EXISTS idx_receipts_submitter_tx_type;
  UPDATE entities SET api_key_hash = '';
  ALTER TABLE entities ALTER COLUMN api_key_hash SET NOT NULL;
  ALTER TABLE handshake_consumptions DROP COLUMN consumed_by_action;
  ALTER TABLE signoff_challenges DROP CONSTRAINT signoff_challenges_handshake_id_fkey,
    ADD CONSTRAINT signoff_challenges_handshake_id_fkey
      FOREIGN KEY (handshake_id) REFERENCES handshakes (handshake_id);
  ALTER TABLE signoff_attestations DROP CONSTRAINT signoff_attestations_handshake_id_fkey,
    ADD CONSTRAINT signoff_attestations_handshake_id_fkey
      FOREIGN KEY (handshake_id) REFERENCES handshakes (handshake_id);
  ALTER TABLE signoff_events DROP CONSTRAINT signoff_events_handshake_id_fkey,
    ADD CONSTRAINT signoff_events_handshake_id_fkey
      FOREIGN KEY (handshake_id) REFERENCES handshakes (handshake_id);
  ALTER TABLE continuity_claims
    DROP COLUMN withdrawn_at, DROP COLUMN withdrawn_by, DROP COLUMN withdrawn_reason,
    DROP COLUMN frozen_dispute_id, DROP CONSTRAINT continuity_claims_status_check,
    ADD CONSTRAINT continuity_claims_status_check CHECK (status IN (
      'pending', 'under_challenge', 'approved_full', 'approved_partial', 'rejected',
      'frozen_pending_dispute', 'expired'));
  ALTER TABLE trust_reports DROP COLUMN reporter_ip_hash;
  DROP INDEX idx_trust_reports_entity_type_created;
  ALTER TABLE webhook_deliveries RENAME COLUMN attempts TO attempt_count;
  ALTER TABLE webhook_deliveries RENAME COLUMN response_status TO http_status;
  ALTER TABLE webhook_deliveries ADD COLUMN max_attempts INTEGER NOT NULL DEFAULT 5,
    ADD COLUMN failed_at TIMESTAMPTZ;
  ALTER TABLE webhook_endpoints RENAME COLUMN failure_count TO consecutive_failures;
  ALTER TABLE webhook_endpoints DROP COLUMN last_success_at, ADD COLUMN description TEXT;
`;

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
let database: MigratedDatabase;

/** Prepares something as the owner of the database. */
async function given(sql: string, values: unknown[] = []): Promise<any> {
  return (await database.client.query(sql, values)).rows[0];
}

/** Runs one statement with the application's role. */
async function run(sql: string, values: unknown[] = []): Promise<any> {
  await given('SET ROLE service_role');
  try {
    return await given(sql, values);
  } finally {
    // In a transaction that has failed, the rollback resets the role.
    await given('RESET ROLE').catch(() => undefined);
  }
}

/** Every column, constraint and index of the public schema. */
async function shape(): Promise<Record<string, string>> {
  const { rows } = await database.client.query(`
    SELECT 'column ' || attrelid::regclass || '.' || attname AS name,
           pg_catalog.format_type(atttypid, atttypmod) || ' ' || attnotnull || ' '
             || COALESCE(pg_catalog.pg_get_expr(adbin, adrelid), '') AS definition
      FROM pg_catalog.pg_attribute
      JOIN pg_catalog.pg_class ON pg_class.oid = attrelid AND relkind = 'r'
      LEFT JOIN pg_catalog.pg_attrdef ON adrelid = attrelid AND adnum = attnum
     WHERE relnamespace = 'public'::regnamespace AND attnum > 0 AND NOT attisdropped
    UNION ALL
    SELECT 'constraint ' || conrelid::regclass || '.' || conname, pg_catalog.pg_get_constraintdef(oid)
      FROM pg_catalog.pg_constraint WHERE connamespace = 'public'::regnamespace AND conrelid <> 0
    UNION ALL
    SELECT 'index ' || indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname = 'public'`);
  return Object.fromEntries(rows.map((row) => [row.name, row.definition]));
}

const POLICY_RULES = {
  accountable_signoff: {
    accountable_role: 'responder', action_types: ['wire_transfer'], allowed_methods: ['passkey'],
    authority_class: 'treasury_officer', max_ttl_seconds: 300, organization_id: 'org',
    required: true, required_assurance: 'substantial',
  },
};

/** A handshake that verification has finished. Its id is also its binding hash. */
async function verifiedHandshake(): Promise<{ handshake: string; binding: string }> {
  const { handshake } = await given(`
    INSERT INTO handshakes (mode, policy_id_legacy, policy_id, policy_version_number, policy_hash,
                            action_type, status, verified_at)
    SELECT 'mutual', policy_key, policy_id, version, signoff_policy_rules_hash(rules),
           'wire_transfer', 'verified', now()
      FROM handshake_policies WHERE policy_key = 'test' RETURNING handshake_id AS handshake`);
  await given(
    `INSERT INTO handshake_parties (handshake_id, party_role, entity_ref, verified_status)
     VALUES ($1, 'initiator', 'requester', 'verified'), ($1, 'responder', 'approver', 'verified')`,
    [handshake],
  );
  const { binding } = await given(
    `INSERT INTO handshake_bindings (handshake_id, payload_hash, nonce, binding_hash, policy_hash,
                                     expires_at, consumed_at, consumed_by, consumed_for)
     SELECT handshake_id, 'payload', handshake_id::text, handshake_id::text, policy_hash,
            now() + interval '1 hour', now(), 'verifier', 'handshake_verified:' || handshake_id
       FROM handshakes WHERE handshake_id = $1 RETURNING id AS binding`,
    [handshake],
  );
  return { handshake, binding };
}

async function entity(name: string): Promise<{ id: string }> {
  return run(
    `INSERT INTO entities (entity_id, owner_id, display_name, entity_type, description, organization_id)
     VALUES ($1, 'owner', $1, 'agent', 'test', '@org:test') RETURNING id`,
    [`${name}-${randomUUID()}`],
  );
}

async function receipt(about: string, transaction: string, key: string = randomUUID()): Promise<unknown> {
  return run(
    `INSERT INTO receipts (receipt_id, idempotency_key, entity_id, submitted_by, transaction_ref,
                           transaction_type, composite_score, receipt_hash, previous_hash)
     SELECT $1, $2, subject.id, submitter.id, $3, 'service', 90, $1, $1
       FROM entities subject, entities submitter
      WHERE subject.entity_id = $4 AND submitter.entity_id = 'new'`,
    [randomUUID(), key, transaction, about],
  );
}

/** Requests, gives and uses an approval, like lib/signoff does. */
async function approval(): Promise<unknown> {
  const { handshake, binding } = await verifiedHandshake();
  const challenge = randomUUID();
  await run(
    `SELECT issue_challenge_atomic($1, $2, $3, 'requester', now() + interval '5 minutes', '{}')`,
    [challenge, handshake, handshake],
  );
  const { evidence } = await given(
    `INSERT INTO signoff_ceremony_evidence (challenge_id, human_entity_ref, authority_id, auth_method,
       assurance_level, channel, evidence_hash, verified_at, expires_at)
     SELECT challenge_id, accountable_actor_ref, authority_id, 'passkey', 'substantial', 'web',
            challenge_id::text, now(), now() + interval '5 minutes'
       FROM signoff_challenges WHERE challenge_id = $1 RETURNING evidence_id AS evidence`,
    [challenge],
  );
  const signoff = randomUUID();
  await run(
    `SELECT approve_attestation_atomic($1, $2, $3, $4, 'approver', 'passkey', 'substantial', 'web',
       now() + interval '4 minutes', 'hash', jsonb_build_object('ceremony_evidence_id', $5::text))`,
    [signoff, challenge, binding, handshake, evidence],
  );
  await run(
    `SELECT consume_signoff_atomic($1, $2, 'execution', $3, $4, 'approver')`,
    [signoff, handshake, binding, challenge],
  );
  return run(
    `SELECT consumed_by_action,
            (SELECT array_agg(event_type ORDER BY created_at, event_type) FROM signoff_events
              WHERE signoff_events.handshake_id = $2) AS events
       FROM handshake_consumptions WHERE handshake_id = $1`,
    [handshake, binding],
  );
}

async function consumption(): Promise<unknown> {
  const { handshake } = await verifiedHandshake();
  return run(
    `SELECT consumed_by_action
       FROM consume_handshake_atomic($1, $2, 'service', 'test', 'requester', 'pay')`,
    [handshake, handshake],
  );
}

async function withdrawal(): Promise<unknown> {
  const claim = `claim-${randomUUID()}`;
  const filed = await run(
    `SELECT file_continuity_claim_atomic($1, 'principal', 'new', 'old', 'new', 'key_rotation') AS result`,
    [claim],
  );
  expect(filed.result).not.toHaveProperty('error');
  return (await run(`SELECT withdraw_continuity_claim_atomic($1, 'new', 'mistake') AS result`, [claim])).result;
}

async function delivery(): Promise<unknown> {
  const { id } = await run(
    `INSERT INTO webhook_deliveries (endpoint_id, event_type, payload)
     SELECT endpoint_id, 'test', '{}' FROM webhook_endpoints RETURNING delivery_id AS id`,
  );
  await run(
    `UPDATE webhook_endpoints SET failure_count = 0, last_success_at = now(), updated_at = now()`,
  );
  return run(
    `UPDATE webhook_deliveries SET status = 'delivered', attempts = attempts + 1, response_status = 200
      WHERE delivery_id = $1 RETURNING attempts, response_status`,
    [id],
  );
}

async function report(): Promise<unknown> {
  await run(`SELECT count(*) FROM trust_reports WHERE reporter_ip_hash = 'hash'`);
  return run(
    `INSERT INTO trust_reports (report_id, entity_id, report_type, description, reporter_ip_hash)
     SELECT $1, id, 'other', 'test', 'hash' FROM entities WHERE entity_id = 'old' RETURNING reporter_ip_hash`,
    [randomUUID()],
  );
}

const MISSING_COLUMN = { code: '42703' };
// What the application does, how the hosted database refuses it, and the result.
const OPERATIONS: Array<[string, () => Promise<unknown>, object, unknown]> = [
  ['registering an entity', () => entity('registered'), { code: '23502', column: 'api_key_hash' },
    { id: expect.any(String) }],
  ['storing a receipt', () => receipt('old', 'order-1'), MISSING_COLUMN, undefined],
  ['requesting, giving and using an approval', approval,
    { code: '23503', constraint: 'signoff_challenges_handshake_id_fkey' },
    { consumed_by_action: expect.any(String), events: ['challenge_issued', 'signoff_approved', 'signoff_consumed'] }],
  ['consuming a handshake', consumption, MISSING_COLUMN, { consumed_by_action: 'pay' }],
  ['withdrawing a continuity claim', withdrawal, MISSING_COLUMN,
    expect.objectContaining({ status: 'withdrawn' })],
  ['delivering a webhook', delivery, MISSING_COLUMN, { attempts: 1, response_status: 200 }],
  ['taking a trust report', report, MISSING_COLUMN, { reporter_ip_hash: 'hash' }],
];

suite('the declared schema', () => {
  let declared: Record<string, string>;

  beforeAll(async () => {
    database = await createMigratedDatabase('20261230080000');
    declared = await shape();
    await given(
      `INSERT INTO handshake_policies (policy_key, name, mode, rules) VALUES ('test', 'test', 'mutual', $1)`,
      [JSON.stringify(POLICY_RULES)],
    );
    await given(`
      INSERT INTO authorities (key_id, public_key, role, organization_id, subject_type, subject_ref)
      VALUES ('key', 'key', 'treasury_officer', 'org', 'human_approver', 'approver')`);
    await given(`INSERT INTO principals (principal_id, principal_type, display_name)
      VALUES ('principal', 'organization', 'test')`);
    await given(`
      INSERT INTO entities (entity_id, owner_id, display_name, entity_type, description, principal_id)
      SELECT name, 'owner', name, 'agent', 'test', principals.id
        FROM principals, (VALUES ('old'), ('new'), ('other')) AS names (name)`);
    await given(`
      WITH tenant AS (INSERT INTO tenants (name, slug) VALUES ('test', 'test') RETURNING tenant_id)
      INSERT INTO webhook_endpoints (tenant_id, url, secret, events, failure_count)
      SELECT tenant_id, 'https://example.com', 'secret', '{test}', 3 FROM tenant`);
  });

  afterAll(() => database?.drop());

  it('stays as it is in a database built from the migrations, except for one index', async () => {
    await receipt('old', 'order-0');
    await expect(receipt('other', 'order-0')).rejects.toMatchObject({
      code: '23505', constraint: 'idx_receipts_submitter_tx_type',
    });

    await database.client.query(REPAIR);

    await receipt('other', 'order-0');
    delete declared['index idx_receipts_submitter_tx_type'];
    expect(await shape()).toEqual(declared);
  });

  it.each(OPERATIONS)('%s fails in the hosted database', async (_name, operation, refusal) => {
    await given('BEGIN');
    try {
      await database.client.query(AS_HOSTED);
      await expect(operation()).rejects.toMatchObject(refusal);
    } finally {
      await given('ROLLBACK');
    }
  });

  describe('in the hosted database, after the repair', () => {
    const EARLIER_REQUEST = `
      SELECT to_jsonb(signoff_challenges) AS row FROM signoff_challenges
       WHERE signoff_policy_id = 'earlier'`;
    let earlier: unknown;
    let kept: unknown;

    beforeAll(async () => {
      await database.client.query(AS_HOSTED);
      // From before the functions stored the id of the binding.
      const { handshake } = await verifiedHandshake();
      await given(
        `INSERT INTO signoff_challenges (handshake_id, binding_hash, accountable_actor_ref,
           signoff_policy_id, signoff_policy_hash, expires_at)
         VALUES ($1, 'binding', 'approver', 'earlier', 'hash', now() - interval '1 day')`,
        [handshake],
      );
      earlier = await given(EARLIER_REQUEST);
      await database.client.query(REPAIR);
      kept = {
        request: await given(EARLIER_REQUEST),
        webhook: await given('SELECT failure_count FROM webhook_endpoints'),
      };
    });

    it('still has its earlier rows and values', () => {
      expect(kept).toEqual({ request: earlier, webhook: { failure_count: 3 } });
    });

    it('has everything that the migrations declare', async () => {
      const expected = { ...declared };
      // The hosted database already has a unique index on binding_hash alone.
      delete expected['index idx_consumption_binding_action'];
      // Earlier rows hold the id of the handshake, so only new rows are checked.
      for (const table of ['signoff_challenges', 'signoff_attestations', 'signoff_events']) {
        expected[`constraint ${table}.${table}_handshake_id_fkey`] += ' NOT VALID';
      }
      expect(await shape()).toMatchObject(expected);
    });

    it.each(OPERATIONS)('%s works', async (_name, operation, _refusal, result) => {
      expect(await operation()).toEqual(result);
    });

    it('refuses a second receipt with the same key', async () => {
      await receipt('old', 'order-2', 'key');
      await expect(receipt('old', 'order-3', 'key')).rejects.toMatchObject({
        code: '23505', constraint: 'idx_receipts_idempotency_key',
      });
    });

    it('does not change when the repair runs again', async () => {
      const once = await shape();
      await database.client.query(REPAIR);
      expect(await shape()).toEqual(once);
    });
  });
});
