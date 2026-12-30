// SPDX-License-Identifier: Apache-2.0
//
// The routes that write through protocolWrite(): real route handlers, the real
// database client and a PostgreSQL with every migration. A mocked database
// accepts any type; this one compares ids and stores numbers as production does.
import { createHash, randomBytes, randomUUID } from 'node:crypto';

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { POST as disputeCommit } from '../app/api/commit/[commitId]/dispute/route.js';
import { POST as issueCommit } from '../app/api/commit/issue/route.js';
import { POST as checkCommit } from '../app/api/commit/verify/route.js';
import { POST as fileDispute } from '../app/api/disputes/file/route.js';
import { POST as respond } from '../app/api/disputes/respond/route.js';
import { POST as fileReport } from '../app/api/disputes/report/route.js';
import { POST as withdraw } from '../app/api/disputes/withdraw/route.js';
import { POST as confirmReceipt } from '../app/api/receipts/confirm/route.js';
import { POST as submitReceipt } from '../app/api/receipts/submit/route.js';
import { POST as initiate } from '../app/api/handshake/route.js';
import { POST as present } from '../app/api/handshake/[handshakeId]/present/route.js';
import { POST as askGate } from '../app/api/trust/gate/route.js';
import { POST as preflight } from '../app/api/trust/install-preflight/route.js';
import { GET as checkReceipt } from '../app/api/verify/[receiptId]/route.js';
import { canonicalResolveDispute, materializeTrustProfile } from '../lib/canonical-writer.js';
import { logger } from '../lib/logger.js';
import { databaseApi } from './helpers/database-api';
import { createMigratedDatabase, type MigratedDatabase } from './helpers/migrated-database';

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
let database: MigratedDatabase;

async function sql(text: string, values: unknown[] = []): Promise<any[]> {
  return (await database.client.query(text, values)).rows;
}

interface Entity { id: string; name: string; key: string }

async function apiKey(entityId: string): Promise<string> {
  const key = `ep_live_${randomBytes(32).toString('hex')}`;
  await sql('INSERT INTO api_keys (entity_id, key_hash, key_prefix) VALUES ($1, $2, $3)',
    [entityId, createHash('sha256').update(key).digest('hex'), key.slice(0, 16)]);
  return key;
}

/** An entity with an API key. `name` is its public id, `id` the internal one. */
async function entity(): Promise<Entity> {
  const name = `entity-${randomBytes(4).toString('hex')}`;
  const [{ id }] = await sql(
    `INSERT INTO entities (entity_id, display_name, description, entity_type, owner_id)
     VALUES ($1, $1, 'test', 'agent', 'owner') RETURNING id`, [name]);
  return { id, name, key: await apiKey(id) };
}

/** A receipt that `submitter` left about `subject`. */
async function receipt(subject: Entity, submitter: Entity): Promise<string> {
  const receiptId = `ep_rcpt_${randomBytes(8).toString('hex')}`;
  await sql(
    `INSERT INTO receipts (receipt_id, entity_id, submitted_by, transaction_ref, transaction_type,
                           composite_score, receipt_hash, previous_hash)
     VALUES ($1, $2, $3, $1, 'purchase', 20, $1, $4)`,
    [receiptId, subject.id, submitter.id, randomUUID()]);
  return receiptId;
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
     SELECT id, $1, id, id, 'purchase', 95, 95, 90, true, id, gen_random_uuid() FROM submitter`,
    [subject.id, `submitter-${randomBytes(4).toString('hex')}-`]);
  return subject;
}

interface From { key?: string; address?: string }

async function send(route: any, body: unknown, from: From = {}, params = {}): Promise<{ status: number; body: any }> {
  const response = await route(new Request('https://www.emiliaprotocol.ai/api', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(from.key ? { authorization: `Bearer ${from.key}` } : {}),
      ...(from.address ? { 'x-vercel-forwarded-for': from.address } : {}),
    },
    body: JSON.stringify(body),
  }), { params: Promise.resolve(params) });
  return { status: response.status, body: await response.json() };
}

const dispute = (receiptId: string, from: Entity) => (
  send(fileDispute, { receipt_id: receiptId, reason: 'inaccurate_signals' }, from));

suite('routes that write', () => {
  beforeAll(async () => {
    database = await createMigratedDatabase('99999999999999');
    await sql('SET ROLE service_role');
    vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://database.test');
    vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'test-only');
    vi.stubEnv('VERCEL', '1'); // The address of a caller is in x-vercel-forwarded-for.
    vi.stubGlobal('fetch', databaseApi(database.client, (refusal) => refusals.push(refusal)));
  }, 60_000);

  afterAll(async () => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    await database?.drop();
  });

  const refusals: string[] = [];
  const warning = vi.spyOn(logger, 'warn');
  const review = (pattern: string) => expect(warning).toHaveBeenCalledWith(
    '[protocolWrite] Accepted, for operator review', expect.objectContaining({ pattern, action: 'flag_for_review' }));

  afterEach(async () => {
    expect(refusals.splice(0)).toEqual([]);
    warning.mockClear();
    await sql('DELETE FROM trust_reports');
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

    it('are accepted in the evidence of a dispute', async () => {
      const [subject, submitter] = [await entity(), await entity()];

      const { status } = await send(fileDispute, {
        receipt_id: await receipt(subject, submitter), reason: 'other', evidence: { charged: 19.99 },
      }, subject);

      expect(status).toBe(201);
    });
  });

  describe('POST /api/disputes/report', () => {
    let reports = 0;
    /** Reports an entity. Every description differs, so none repeats an earlier request. */
    const report = (about: string, address?: string, report_type = 'other') => (
      send(fileReport, { entity_id: about, report_type, description: `Report ${reports += 1}` }, { address }));

    it('accepts a report about an entity by its public id', async () => {
      const subject = await entity();

      const { status, body } = await report(subject.name);

      expect([status, body.entity_id]).toEqual([201, subject.name]);
      expect(await sql('SELECT entity_id, status FROM trust_reports WHERE report_id = $1', [body.report_id]))
        .toEqual([{ entity_id: subject.id, status: 'received' }]);
      expect(await sql('SELECT command_type FROM protocol_events WHERE aggregate_id = $1', [body.report_id]))
        .toEqual([{ command_type: 'file_report' }]);
    });

    it('answers 404 for an entity that does not exist', async () => {
      expect((await report('nobody')).status).toBe(404);
    });

    it('refuses the sixth report of one type about one entity from one address, and nobody else', async () => {
      const subject = await entity();
      for (let i = 0; i < 5; i += 1) expect((await report(subject.name, '192.0.2.1')).status).toBe(201);

      const sixth = await report(subject.name, '192.0.2.1');

      expect([sixth.status, sixth.body.pattern]).toEqual([429, 'repeated_identical_reports']);
      // Five reports about yourself do not keep the report of another person out.
      expect((await report(subject.name, '192.0.2.2')).status).toBe(201);
    });

    it('refuses the eleventh report from one address, and nobody else', async () => {
      for (let i = 0; i < 10; i += 1) expect((await report((await entity()).name, '192.0.2.1')).status).toBe(201);
      const subject = await entity();

      const eleventh = await report(subject.name, '192.0.2.1');

      expect([eleventh.status, eleventh.body.pattern]).toEqual([429, 'ip_report_flooding']);
      expect((await report(subject.name, '192.0.2.2')).status).toBe(201);
    });

    it('accepts a report about an entity that many others have reported, and tells the operator', async () => {
      const subject = await entity();
      for (let i = 0; i < 10; i += 1) await report(subject.name, `192.0.2.${i}`);
      expect(warning).not.toHaveBeenCalled();

      expect((await report(subject.name, '192.0.2.99')).status).toBe(201);
      review('brigading');
    });

    it('limits nobody for the reports of others when it does not know the address', async () => {
      const subject = await entity();
      for (let i = 0; i < 11; i += 1) expect((await report(subject.name)).status).toBe(201);
    });
  });

  describe('POST /api/disputes/file', () => {
    it('lets an entity dispute every receipt about it, several on one day', async () => {
      const [subject, submitter] = [await entity(), await entity()];

      for (let i = 0; i < 2; i += 1) {
        const { status, body } = await dispute(await receipt(subject, submitter), subject);
        expect([status, body.filed_by_type, body.status]).toEqual([201, 'receipt_subject', 'open']);
        expect(await sql('SELECT command_type FROM protocol_events WHERE aggregate_id = $1', [body.dispute_id]))
          .toEqual([{ command_type: 'file_dispute' }]);
      }
    });

    it('lets the submitter and a third party dispute a receipt', async () => {
      const [subject, submitter, other] = [await entity(), await entity(), await entity()];

      expect((await dispute(await receipt(subject, submitter), submitter)).body.filed_by_type).toBe('affected_entity');
      expect((await dispute(await receipt(subject, submitter), other)).body.filed_by_type).toBe('third_party');
    });

    it('answers 404 for a receipt that does not exist, and 409 while a dispute is open', async () => {
      const [subject, submitter] = [await entity(), await entity()];
      const receiptId = await receipt(subject, submitter);
      await dispute(receiptId, subject);

      expect((await dispute('ep_rcpt_none', subject)).status).toBe(404);
      expect((await dispute(receiptId, submitter)).status).toBe(409);
    });

    it('accepts a dispute against an entity that has just disputed a receipt about the filer, and tells the operator', async () => {
      const [subject, submitter] = [await entity(), await entity()];
      expect((await dispute(await receipt(subject, submitter), submitter)).status).toBe(201);
      expect(warning).not.toHaveBeenCalled();

      expect((await dispute(await receipt(subject, submitter), subject)).status).toBe(201);
      review('retaliatory_filing');
    });

    it('refuses the eleventh dispute of one entity within a day, and nobody else', async () => {
      const [subject, submitter] = [await entity(), await entity()];
      for (let i = 0; i < 10; i += 1) expect((await dispute(await receipt(subject, submitter), subject)).status).toBe(201);

      const { status, body } = await dispute(await receipt(subject, submitter), subject);

      expect([status, body.type.split('/').at(-1)]).toEqual([429, 'abuse_detected']);
      expect(body.detail).toContain('dispute_flooding');
      expect((await dispute(await receipt(subject, submitter), submitter)).status).toBe(201);
    });
  });

  describe('POST /api/receipts/confirm', () => {
    /** A receipt that waits for the entity it is about. */
    async function pending(subject: Entity, submitter: Entity, deadline: string | null): Promise<string> {
      const receiptId = await receipt(subject, submitter);
      await sql(
        `UPDATE receipts SET bilateral_status = 'pending_confirmation',
                             confirmation_deadline = now() + $2::interval WHERE receipt_id = $1`, [receiptId, deadline]);
      return receiptId;
    }
    const stored = async (receiptId: string) => (await sql(
      'SELECT bilateral_status, provenance_tier FROM receipts WHERE receipt_id = $1', [receiptId]))[0];

    it.each([['before its deadline', '1 hour'], ['without a deadline', null]])('accepts an answer %s', async (_when, deadline) => {
      const [subject, submitter] = [await entity(), await entity()];
      const [first, second] = [await pending(subject, submitter, deadline), await pending(subject, submitter, deadline)];

      expect((await send(confirmReceipt, { receipt_id: first, confirm: true }, subject)).status).toBe(200);
      expect(await stored(first)).toEqual({ bilateral_status: 'confirmed', provenance_tier: 'bilateral' });
      expect((await send(confirmReceipt, { receipt_id: second, confirm: false }, subject)).status).toBe(200);
      expect(await stored(second)).toEqual({ bilateral_status: 'disputed', provenance_tier: 'self_attested' });
    });

    it('refuses an answer that is late, from somebody else or about no receipt', async () => {
      const [subject, submitter] = [await entity(), await entity()];
      const [late, open] = [await pending(subject, submitter, '-1 hour'), await pending(subject, submitter, '1 hour')];

      expect((await send(confirmReceipt, { receipt_id: late, confirm: true }, subject)).status).toBe(410);
      expect((await send(confirmReceipt, { receipt_id: open, confirm: true }, submitter)).status).toBe(403);
      expect((await send(confirmReceipt, { receipt_id: 'ep_rcpt_none', confirm: true }, subject)).status).toBe(404);
      expect([(await stored(late)).bilateral_status, (await stored(open)).bilateral_status]).toEqual(['expired', 'pending_confirmation']);
    });
  });

  describe('an open dispute', () => {
    const ask = async (subject: Entity) => {
      const { body } = await send(askGate, { entity_id: subject.name, action: 'transact', policy: 'permissive' }, subject);
      return [body.decision, body.profile_summary.evidence_level];
    };
    const receiptsAbout = async (subject: Entity) => (await sql(
      'SELECT receipt_id FROM receipts WHERE entity_id = $1 AND submitter_established', [subject.id])).map((row) => row.receipt_id);
    /** The entity that submitted a receipt. */
    const submitterOf = async (receiptId: string): Promise<Entity> => {
      const [{ id, name }] = await sql(
        'SELECT e.id, e.entity_id AS name FROM entities e JOIN receipts r ON r.submitted_by = e.id WHERE r.receipt_id = $1', [receiptId]);
      return { id, name, key: await apiKey(id) };
    };
    // A dispute lowers what a receipt counts from 0.27 to 30 percent of that.
    const lower = (evidence: number, disputes: number) => expect.closeTo(evidence - disputes * 0.7 * 0.27, 1);

    it.each(['the entity it is about', 'the entity that submitted it'])('lowers what a receipt counts when %s files it', async (filer) => {
      const subject = await trusted();
      const receipts = await receiptsAbout(subject);
      const [decision, evidence] = await ask(subject);
      expect(decision).toBe('allow');

      const filed: Array<[Entity, string]> = [];
      for (const receiptId of receipts.slice(0, 5)) {
        const party = filer === 'the entity it is about' ? subject : await submitterOf(receiptId);
        filed.push([party, (await dispute(receiptId, party)).body.dispute_id]);
      }
      expect(await ask(subject)).toEqual(['deny', lower(evidence, 5)]);

      for (const [party, dispute_id] of filed) expect((await send(withdraw, { dispute_id }, party)).status).toBe(200);
      expect(await ask(subject)).toEqual(['allow', evidence]);
    });

    it('changes nothing when anybody else files it, until an operator decides it', async () => {
      const [subject, outsider] = [await trusted(), await entity()];
      const before = await ask(subject);
      const filed = [];
      for (const receiptId of (await receiptsAbout(subject)).slice(0, 3)) filed.push(await dispute(receiptId, outsider));

      expect(filed.map(({ status, body }) => [status, body.filed_by_type])).toEqual(Array(3).fill([201, 'third_party']));
      expect(await ask(subject)).toEqual(before);
      // After seven days without a response a dispute is under review by itself.
      await sql("UPDATE disputes SET status = 'under_review' WHERE entity_id = $1", [subject.id]);
      await materializeTrustProfile(subject.id);
      expect(await ask(subject)).toEqual(before);

      await canonicalResolveDispute(filed[0].body.dispute_id, 'reversed', 'never happened', 'operator');
      expect((await ask(subject))[1]).toBeCloseTo(before[1] - 0.27, 1);
    });

    it('fails the check of a software policy only when it counts', async () => {
      const [software, outsider] = [await trusted(), await entity()];
      await sql("UPDATE entities SET entity_type = 'mcp_server', software_meta = $2 WHERE id = $1", [software.id, {
        registry_listed: true, server_card_present: true, publisher_verified: true, permission_class: 'read_only',
      }]);
      const failed = async () => (await send(
        preflight, { entity_id: software.name, policy: 'mcp_server_safe_v1' }, software)).body.software_checks.failed;
      const [first, second] = await receiptsAbout(software);

      expect((await dispute(first, outsider)).status).toBe(201);
      // A new account can also make itself a party: it submits a receipt and disputes that.
      const { body } = await send(submitReceipt, {
        entity_id: software.name, transaction_ref: 'order-4', transaction_type: 'purchase', delivery_accuracy: 10,
      }, outsider);
      expect((await dispute(body.receipt.receipt_id, outsider)).body.filed_by_type).toBe('affected_entity');
      expect(await failed()).toEqual([]);

      expect((await dispute(second, await submitterOf(second))).status).toBe(201);
      expect(await failed()).toEqual(['active_disputes: 1 exceeds max 0']);
    });
  });

  it('files a dispute from a commit', async () => {
    const [subject, submitter] = [await entity(), await entity()];
    const commitId = `epc_${randomBytes(16).toString('hex')}`;
    await sql(
      `INSERT INTO commits (commit_id, entity_id, action_type, decision, nonce, signature, public_key,
                            expires_at, status, receipt_id)
       VALUES ($1, $2, 'install', 'allow', $1, 'x', 'x', now(), 'fulfilled', $3)`,
      [commitId, subject.name, await receipt(subject, submitter)]);

    const { status, body } = await send(disputeCommit, {}, subject, { commitId });

    expect([status, body.filed_by_type]).toEqual([201, 'receipt_subject']);
  });

  it('lets the submitter respond and the filer withdraw', async () => {
    const [subject, submitter] = [await entity(), await entity()];
    const first = (await dispute(await receipt(subject, submitter), subject)).body.dispute_id;
    const second = (await dispute(await receipt(subject, submitter), subject)).body.dispute_id;

    expect((await send(respond, { dispute_id: first, response: 'It was late' }, submitter)).status).toBe(200);
    expect((await send(withdraw, { dispute_id: second }, subject)).status).toBe(200);
    expect(await sql('SELECT status FROM disputes WHERE dispute_id = ANY($1) ORDER BY status', [[first, second]]))
      .toEqual([{ status: 'under_review' }, { status: 'withdrawn' }]);
  });
});
