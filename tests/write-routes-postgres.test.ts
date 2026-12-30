// SPDX-License-Identifier: Apache-2.0
//
// The routes that write through protocolWrite(): real route handlers, the real
// database client and a PostgreSQL with every migration. A mocked database
// accepts any type; this one compares ids and stores numbers as production does.
import { createHash, randomBytes } from 'node:crypto';

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { POST as issueCommit } from '../app/api/commit/issue/route.js';
import { POST as checkCommit } from '../app/api/commit/verify/route.js';
import { POST as submitReceipt } from '../app/api/receipts/submit/route.js';
import { POST as initiate } from '../app/api/handshake/route.js';
import { POST as present } from '../app/api/handshake/[handshakeId]/present/route.js';
import { POST as askGate } from '../app/api/trust/gate/route.js';
import { GET as checkReceipt } from '../app/api/verify/[receiptId]/route.js';
import { databaseApi } from './helpers/database-api';
import { createMigratedDatabase, type MigratedDatabase } from './helpers/migrated-database';

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
let database: MigratedDatabase;

async function sql(text: string, values: unknown[] = []): Promise<any[]> {
  return (await database.client.query(text, values)).rows;
}

interface Entity { id: string; name: string; key: string }

/** An entity with an API key. `name` is its public id, `id` the internal one. */
async function entity(): Promise<Entity> {
  const name = `entity-${randomBytes(4).toString('hex')}`;
  const key = `ep_live_${randomBytes(32).toString('hex')}`;
  const [{ id }] = await sql(
    `INSERT INTO entities (entity_id, display_name, description, entity_type, owner_id)
     VALUES ($1, $1, 'test', 'agent', 'owner') RETURNING id`, [name]);
  await sql('INSERT INTO api_keys (entity_id, key_hash, key_prefix) VALUES ($1, $2, $3)',
    [id, createHash('sha256').update(key).digest('hex'), key.slice(0, 16)]);
  return { id, name, key };
}

/** An entity the trust gate approves: twenty established submitters rated it well. */
async function trusted(): Promise<Entity> {
  const subject = await entity();
  await sql(
    `WITH submitter AS (
       INSERT INTO entities (entity_id, display_name, description, entity_type, owner_id)
       SELECT $2 || n, 'Submitter', 'test', 'agent', 'owner' FROM generate_series(1, 20) n RETURNING id)
     INSERT INTO receipts (receipt_id, entity_id, submitted_by, transaction_ref, transaction_type, delivery_accuracy,
                           composite_score, submitter_score, submitter_established, receipt_hash, previous_hash)
     SELECT id, $1, id, id, 'purchase', 95, 95, 90, true, id, id FROM submitter`,
    [subject.id, `submitter-${randomBytes(4).toString('hex')}-`]);
  return subject;
}

async function send(route: any, body: unknown, from?: Entity, params = {}): Promise<{ status: number; body: any }> {
  const response = await route(new Request('https://www.emiliaprotocol.ai/api', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(from ? { authorization: `Bearer ${from.key}` } : {}) },
    body: JSON.stringify(body),
  }), { params: Promise.resolve(params) });
  return { status: response.status, body: await response.json() };
}

suite('routes that write', () => {
  beforeAll(async () => {
    database = await createMigratedDatabase('99999999999999');
    await sql('SET ROLE service_role');
    vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://database.test');
    vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'test-only');
    vi.stubGlobal('fetch', databaseApi(database.client));
  }, 60_000);

  afterAll(async () => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    await database?.drop();
  });

  describe('decimal numbers', () => {
    it('are accepted in a receipt, and its public check recomputes the same hash', async () => {
      const [subject, submitter] = [await entity(), await entity()];

      const { status, body } = await send(submitReceipt, {
        entity_id: subject.name, transaction_ref: 'order-1', transaction_type: 'purchase',
        delivery_accuracy: 92.5, evidence: { amount: 19.99 },
      }, submitter);
      const check = await checkReceipt(new Request('https://www.emiliaprotocol.ai/api') as any, {
        params: Promise.resolve({ receiptId: body.receipt.receipt_id }),
      });

      expect(status).toBe(201);
      expect(await sql('SELECT delivery_accuracy, evidence FROM receipts WHERE receipt_id = $1', [body.receipt.receipt_id]))
        .toEqual([{ delivery_accuracy: 92.5, evidence: { amount: 19.99 } }]);
      expect(await check.json()).toMatchObject({ hash_valid: true });
    });

    it('are accepted in a commit, and a check accepts it', async () => {
      const subject = await entity();

      const { status, body } = await send(issueCommit, {
        action_type: 'install', entity_id: subject.name, max_value_usd: 49.99,
      }, subject);

      expect([status, body.commit.max_value_usd]).toEqual([201, 49.99]);
      expect((await send(checkCommit, { commit_id: body.commit.commit_id })).body.valid).toBe(true);
    });

    it('are accepted by the trust gate, and its decision covers the same amount', async () => {
      const subject = await trusted();
      const action = { entity_id: subject.name, policy: 'permissive', scope: { share: 0.5 } };

      const gate = await send(askGate, { ...action, action: 'transact', value_usd: 49.99 }, subject);
      const { status } = await send(issueCommit, {
        ...action, action_type: 'transact', max_value_usd: 49.99, gate_ref: gate.body.commit_ref,
      }, subject);

      expect([gate.status, gate.body.decision, status]).toEqual([200, 'allow', 201]);
    });

    it('that have already lost digits are refused with the name of the field', async () => {
      const [subject, submitter] = [await entity(), await entity()];

      const { status, body } = await send(submitReceipt, {
        entity_id: subject.name, transaction_ref: 'order-2', transaction_type: 'purchase',
        delivery_accuracy: 92, evidence: { order: 12345678901234567890 },
      }, submitter);

      expect(status).toBe(400);
      expect(body.detail).toMatch(/cannot be recorded exactly: .* \$\.input\.evidence\.order/);
    });

    it('are accepted in a handshake, but not in a claim, which an issuer signs', async () => {
      const [initiator, responder] = [await entity(), await entity()];
      const [policy] = await sql('SELECT policy_id FROM handshake_policies LIMIT 1');

      const handshake = await send(initiate, {
        mode: 'mutual', policy_id: policy.policy_id, action_type: 'transact', payload: { amount: 49.99 },
        parties: [{ role: 'initiator', entity_ref: initiator.name }, { role: 'responder', entity_ref: responder.name }],
      }, initiator);
      const presentation = await send(present, {
        party_role: 'initiator', presentation_type: 'self_asserted', claims: { share: 0.5 },
      }, initiator, { handshakeId: handshake.body.handshake_id });

      expect([handshake.status, presentation.status]).toEqual([201, 400]);
      expect(presentation.body.error.detail).toMatch(/\$\.share: numbers must be safe integers; encode other quantities as strings/);
    });
  });
});
