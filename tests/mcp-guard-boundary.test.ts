// SPDX-License-Identifier: Apache-2.0
//
// Legacy @emilia-protocol/mcp-guard boundary tests. This package is an
// experimental reference wrapper, but adopters may copy it, so attacker-supplied
// tool args must not downgrade trusted server policy.

import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { EPClient } from '../sdks/typescript/src/client.js';
import { readFileSync } from 'node:fs';
import {
  classifyToolCall,
  bindToolAction,
  createPostgresProvenanceLedgerStore,
  createMcpLoopBreaker,
  demandReceipt,
  PROVENANCE_POSTGRES_SQL,
  ProvenanceLedger,
  withMcpGuard as createMcpGuard,
  withCustomerOwnedProtectionGateway,
  withMcpReceiptGuard,
  withMcpLoopBreaker,
} from '../packages/mcp-guard/index.js';
import {
  createProtectionPlan,
} from '../packages/gate/protection-plan.js';
import {
  signProtectionActivation,
  verifyProtectionActivation,
} from '../packages/gate/protection-activation.js';

const withMcpGuard = (handler: (...args: any[]) => any, options: any = {}) =>
  createMcpGuard(handler, { allowEphemeralLedger: true, ...options });

const canon = (v) => (v === null || v === undefined ? JSON.stringify(v)
  : Array.isArray(v) ? `[${v.map(canon).join(',')}]`
    : typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',')}}`
      : JSON.stringify(v));

function mint(action, { outcome = 'allow_with_signoff', quorum = null, members = {} } = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  const payload = {
    receipt_id: 'rcpt_mcp_guard_' + crypto.randomBytes(6).toString('hex'),
    subject: 'agent:mcp-guard-redteam',
    created_at: new Date().toISOString(),
    claim: {
      action_type: action,
      outcome,
      approver: 'ep:approver:mcp-guard',
      ...(quorum ? { quorum } : {}),
    },
    ...members,
  };
  const value = crypto.sign(null, Buffer.from(canon(payload), 'utf8'), privateKey).toString('base64url');
  return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value }, public_key: pub };
}

function fixtureAssurance(doc) {
  const claim = doc?.payload?.claim || {};
  if (claim.outcome === 'allow_with_signoff') return { ok: true, tier: 'class_a', reason: 'fixture_assurance_verified' };
  return { ok: true, tier: 'software', reason: 'fixture_assurance_verified' };
}

describe('@emilia-protocol/mcp-guard boundary hardening', () => {
  const bound = (tool, args, family) => bindToolAction(tool, args, family);

  it('opens the local circuit after the configured identical-call budget', async () => {
    let at = 1_000;
    let runs = 0;
    const breaker = createMcpLoopBreaker({
      maxIdenticalCalls: 3,
      windowMs: 10_000,
      now: () => at,
    });
    const guarded = withMcpLoopBreaker(async (_name, args) => {
      runs += 1;
      return args;
    }, { breaker });

    await guarded('aws.create_instance', { size: 'large' });
    await guarded('aws.create_instance', { size: 'large' });
    await guarded('aws.create_instance', { size: 'large' });
    const blocked = await guarded('aws.create_instance', { size: 'large' });
    expect(blocked.status).toBe(429);
    expect(blocked.code).toBe('emilia_identical_tool_loop');
    expect(runs).toBe(3);

    at += 10_001;
    await guarded('aws.create_instance', { size: 'large' });
    expect(runs).toBe(4);
  });

  it('does not let receipt carriers or argument substitution evade the circuit', async () => {
    let runs = 0;
    const guarded = withMcpLoopBreaker(async () => { runs += 1; }, {
      maxIdenticalCalls: 1,
      windowMs: 10_000,
      now: () => 1_000,
    });
    await guarded('wire', { amount: 10, __ep: { receipt: 'first' } });
    const same = await guarded('wire', { amount: 10, __ep: { receipt: 'second' } });
    expect(same.code).toBe('emilia_identical_tool_loop');
    await guarded('wire', { amount: 11 });
    expect(runs).toBe(2);
  });

  it('fails closed at live-window capacity instead of evicting loop history', () => {
    const breaker = createMcpLoopBreaker({
      maxIdenticalCalls: 2,
      windowMs: 10_000,
      maxEntries: 1,
      now: () => 1_000,
    });
    expect(breaker.check('wire', { destination: 'A' }).ok).toBe(true);
    expect(breaker.check('wire', { destination: 'B' }).reason).toBe('circuit_capacity_exhausted');
    expect(breaker.check('wire', { destination: 'A' }).ok).toBe(true);
    expect(breaker.check('wire', { destination: 'A' }).reason).toBe('identical_tool_loop');
  });

  it('reloads and verifies a durable provenance head after process restart', async () => {
    const persisted: any[] = [];
    const store = {
      durable: true as const,
      async load() { return structuredClone(persisted); },
      async append({ expectedSequence, expectedPreviousHash, entry }) {
        if (expectedSequence !== persisted.length
          || expectedPreviousHash !== (persisted.at(-1)?.entry_hash ?? '')) {
          return { ok: false as const, reason: 'head_conflict' as const };
        }
        persisted.push(structuredClone(entry));
        return { ok: true as const };
      },
    };
    const ledger = await ProvenanceLedger.open({ store });
    await ledger.append({
      tool: 'deploy',
      action: 'deploy.production',
      actionDigest: 'sha256:first',
      receiptRef: { receipt_id: 'receipt:first', receipt_hash: 'sha256:receipt' },
      verified: {
        outcome: 'allow_with_signoff',
        subject: 'agent:test',
        signer: 'approver:test',
      },
    });

    const restarted = await ProvenanceLedger.open({ store });
    expect(restarted.durable).toBe(true);
    expect(restarted.verifyChain()).toEqual({ ok: true, length: 1 });
    expect(restarted.headHash).toBe(persisted[0].entry_hash);
    expect(() => (restarted.entries as any[]).push({ attacker: true })).toThrow();
    expect(restarted.verifyChain()).toEqual({ ok: true, length: 1 });
  });

  it('refuses a corrupt durable provenance chain at startup', async () => {
    const store = {
      durable: true as const,
      async load() {
        return [{
          '@version': 'EP-PROVENANCE-ENTRY-v1',
          sequence: 0,
          at: new Date().toISOString(),
          tool: 'deploy',
          action: 'deploy.production',
          action_digest: 'sha256:first',
          receipt_ref: {},
          verified: null,
          agent_claim: null,
          liability: null,
          prev_entry_hash: null,
          entry_hash: 'sha256:tampered',
        }];
      },
      async append() { return { ok: true as const }; },
    };
    await expect(ProvenanceLedger.open({ store })).rejects.toThrow(/durable provenance chain/i);
  });

  it('requires explicit ephemeral mode when no durable provenance ledger is supplied', () => {
    expect(() => createMcpGuard(async () => ({ ok: true }))).toThrow(/durable provenance ledger/i);
  });

  it('ships an atomic append-only PostgreSQL provenance store contract', () => {
    const sql = readFileSync(
      new URL('../packages/mcp-guard/sql/provenance-ledger-v1.sql', import.meta.url),
      'utf8',
    );
    expect(sql).toMatch(/FOR UPDATE/);
    expect(sql).toMatch(/head_conflict/);
    expect(sql).toMatch(/append-only/);
    expect(sql).toMatch(/singleton boolean PRIMARY KEY DEFAULT true CHECK \(singleton\)/);
    expect(sql).toMatch(/provenance authority domain mismatch/);
    expect(sql).toMatch(/ep_mcp_provenance_binding_permanent/);
    expect(sql).toMatch(/REVOKE ALL ON TABLE public\.ep_mcp_provenance_entries FROM PUBLIC/);
    expect(sql).toMatch(/REVOKE ALL ON FUNCTION public\.ep_mcp_provenance_append/);
  });

  it('binds the PostgreSQL provenance adapter to one tenant and ledger', async () => {
    const calls: Array<{ text: string; params: readonly unknown[] }> = [];
    const store = createPostgresProvenanceLedgerStore({
      tenantId: 'tenant:alpha',
      ledgerId: 'ledger:production',
      query: async (text, params) => {
        calls.push({ text, params });
        return {
          rowCount: 1,
          rows: [{
            result: text === PROVENANCE_POSTGRES_SQL.load
              ? { ok: true, entries: [], head_sequence: -1, head_hash: '' }
              : { ok: true },
          }],
        };
      },
    });
    const ledger = await ProvenanceLedger.open({ store });
    await ledger.append({
      tool: 'deploy',
      action: 'deploy.production',
      actionDigest: 'sha256:first',
      receiptRef: { receipt_id: 'receipt:first', receipt_hash: 'sha256:receipt' },
      verified: {
        outcome: 'allow_with_signoff',
        subject: 'agent:test',
        signer: 'approver:test',
      },
    });
    expect(calls[0]).toEqual({
      text: PROVENANCE_POSTGRES_SQL.load,
      params: ['tenant:alpha', 'ledger:production'],
    });
    expect(calls[1].text).toBe(PROVENANCE_POSTGRES_SQL.append);
    expect(calls[1].params.slice(0, 4)).toEqual([
      'tenant:alpha', 'ledger:production', 0, '',
    ]);
  });

  it('does not invoke the protected tool when durable provenance append fails', async () => {
    const ledger = await ProvenanceLedger.open({
      store: {
        durable: true,
        async load() { return []; },
        async append() { throw new Error('provenance database unavailable'); },
      },
    });
    let ran = false;
    const guarded = createMcpGuard(async () => {
      ran = true;
      return { deleted: true };
    }, {
      ledger,
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    const receipt = mint(bound('delete_repo', {}, 'github.repo.delete'));
    await expect(guarded('delete_repo', { __ep: { receipt } }))
      .rejects.toThrow('provenance database unavailable');
    expect(ran).toBe(false);
  });

  it.skipIf(!process.env.MCP_PROVENANCE_POSTGRES_TEST_URL)(
    'persists and reloads provenance through a real PostgreSQL restart boundary',
    async () => {
      const { Pool } = await import('pg');
      const pool = new Pool({
        connectionString: process.env.MCP_PROVENANCE_POSTGRES_TEST_URL,
        max: 4,
      });
      try {
        const sql = readFileSync(
          new URL('../packages/mcp-guard/sql/provenance-ledger-v1.sql', import.meta.url),
          'utf8',
        );
        await pool.query(sql);
        await pool.query(
          'SELECT public.ep_mcp_provenance_bind($1::text, $2::text)',
          ['tenant:integration', 'ledger:restart'],
        );
        await expect(pool.query(
          'SELECT public.ep_mcp_provenance_load($1::text, $2::text)',
          ['tenant:other', 'ledger:restart'],
        )).rejects.toThrow(/authority domain mismatch/);
        const store = createPostgresProvenanceLedgerStore({
          tenantId: 'tenant:integration',
          ledgerId: 'ledger:restart',
          query: (text, params) => pool.query(text, [...params]) as any,
        });
        const firstProcess = await ProvenanceLedger.open({ store });
        await firstProcess.append({
          tool: 'deploy',
          action: 'deploy.production',
          actionDigest: 'sha256:first',
          receiptRef: { receipt_id: 'receipt:first', receipt_hash: 'sha256:receipt' },
          verified: {
            outcome: 'allow_with_signoff',
            subject: 'agent:test',
            signer: 'approver:test',
          },
        });

        const restartedProcess = await ProvenanceLedger.open({ store });
        expect(restartedProcess.verifyChain()).toEqual({ ok: true, length: 1 });
        await expect(pool.query(
          "UPDATE public.ep_mcp_provenance_entries SET entry_json = '{}'::jsonb",
        )).rejects.toThrow(/append-only/);

        const concurrentA = await ProvenanceLedger.open({ store });
        const concurrentB = await ProvenanceLedger.open({ store });
        const nextEntry = {
          tool: 'release',
          action: 'payment.release',
          actionDigest: 'sha256:second',
          receiptRef: { receipt_id: 'receipt:second', receipt_hash: 'sha256:receipt2' },
          verified: {
            outcome: 'allow_with_signoff',
            subject: 'agent:test',
            signer: 'approver:test',
          },
        };
        const raced = await Promise.allSettled([
          concurrentA.append(nextEntry),
          concurrentB.append(nextEntry),
        ]);
        expect(raced.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
        expect(raced.filter((result) => result.status === 'rejected')).toHaveLength(1);
        const finalProcess = await ProvenanceLedger.open({ store });
        expect(finalProcess.verifyChain()).toEqual({ ok: true, length: 2 });
      } finally {
        await pool.end();
      }
    },
  );

  it('does not let attacker-controlled __ep.irreversible=false downgrade trusted policy', () => {
    expect(classifyToolCall('delete_repo', { __ep: { irreversible: false } }, {
      annotations: { delete_repo: { irreversible: true } },
    })).toEqual({ irreversible: true, reason: 'annotation' });

    expect(classifyToolCall('delete_repo', { __ep: { irreversible: false } }, {
      policy: () => true,
    })).toEqual({ irreversible: true, reason: 'policy_fn' });

    expect(classifyToolCall('delete_repo', { __ep: { irreversible: false } }, {
      defaultIrreversible: true,
    })).toEqual({ irreversible: true, reason: 'default' });
  });

  it('honours a policy that returns classifyToolCall\'s own shape, and still fails closed on junk', () => {
    // A policy written as `(name) => ({ irreversible: false })` mirrors the shape
    // this very function returns, so it is the obvious thing to write. Only a bare
    // boolean was read, so the object fell through to defaultIrreversible. That
    // failed CLOSED, which is the safe direction and is exactly why nobody noticed:
    // the operator's intent was dropped in silence and every call stayed gated.
    expect(classifyToolCall('list_tables', {}, { policy: () => ({ irreversible: false }) }))
      .toEqual({ irreversible: false, reason: 'policy_fn' });
    expect(classifyToolCall('delete_repo', {}, { policy: () => ({ irreversible: true }) }))
      .toEqual({ irreversible: true, reason: 'policy_fn' });

    // A bare `true` escalates. A bare `false` is not a verdict (see below).
    expect(classifyToolCall('delete_repo', {}, { policy: () => true, defaultIrreversible: false }))
      .toEqual({ irreversible: true, reason: 'policy_fn' });

    // Everything that is not an explicit boolean decision still fails closed.
    for (const policy of [
      () => ({ nope: 1 }),
      () => ({ irreversible: 'false' }),
      () => undefined,
      () => null,
      () => 'false',
    ]) {
      expect(classifyToolCall('delete_repo', {}, { policy }))
        .toEqual({ irreversible: true, reason: 'default' });
    }

    // A throwing classifier is still treated as irreversible.
    expect(classifyToolCall('delete_repo', {}, { policy: () => { throw new Error('boom'); } }))
      .toEqual({ irreversible: true, reason: 'policy_fn_threw' });

    // An attacker-supplied per-call downgrade still cannot beat an object policy.
    expect(classifyToolCall('delete_repo', { __ep: { irreversible: true } }, {
      policy: () => ({ irreversible: false }),
    })).toEqual({ irreversible: true, reason: 'per_call_override' });
  });

  // The shape the README showed: it recognises some dangerous names and answers
  // `false` for all others. That `false` once beat `defaultIrreversible: true`.
  it('REGRESSION: a policy that answers a plain false does not mark a tool harmless', async () => {
    const policy = (name: string) => /^(release|delete|wire|transfer)_/.test(name);
    const forgotten = ['send_payment', 'Wire_funds', 'refund_customer', 'drop_table', 'grant_admin', 'execute_sql'];
    for (const defaults of [{}, { defaultIrreversible: true }]) {
      let runs = 0;
      const guarded = withMcpGuard(async () => { runs += 1; }, { policy, ...defaults });
      for (const name of forgotten) {
        expect(classifyToolCall(name, {}, { policy, ...defaults })).toEqual({ irreversible: true, reason: 'default' });
        expect((await guarded(name, { amount: 1 })).ep_refused).toBe(true);
      }
      expect(runs).toBe(0);
    }
    // The same classifier decides for the SDK-driven wrapper.
    let mutated = false;
    const viaSdk = withMcpReceiptGuard(async () => { mutated = true; }, {
      client: { requireReceipt: async () => ({ result: 'held' }) },
      policy,
      annotations: { send_payment: { targetResourceId: 'pi_1' } },
    });
    expect(await viaSdk('send_payment', { amount: 1 })).toBe('held');
    expect(mutated).toBe(false);
  });

  it('explicit answers still mark a tool harmless: an object, an annotation, or a lowered default', async () => {
    const options = [
      { policy: () => ({ irreversible: false }) },
      { annotations: { list_tables: { irreversible: false } }, policy: () => true },
      { policy: () => false, defaultIrreversible: false },
    ];
    for (const option of options) {
      let ran = false;
      await withMcpGuard(async () => { ran = true; }, option)('list_tables', {});
      expect(ran).toBe(true);
    }
  });

  it('only the literal false lowers the default', () => {
    for (const defaultIrreversible of [null, 0, '', 'false', undefined]) {
      expect(classifyToolCall('new_tool', {}, { defaultIrreversible })).toEqual({ irreversible: true, reason: 'default' });
    }
    expect(classifyToolCall('new_tool', {}, { defaultIrreversible: false })).toEqual({ irreversible: false, reason: 'default' });
  });

  it('retains no attacker-keyed per-action gate cache', () => {
    const source = readFileSync(
      new URL('../packages/mcp-guard/src/index.ts', import.meta.url),
      'utf8',
    );
    expect(source).not.toMatch(/const\s+gates\s*=\s*new\s+Map/);
    expect(source).not.toMatch(/gates\.(?:has|set|get)\s*\(/);
  });

  it('still allows per-call metadata to escalate a call to irreversible', () => {
    expect(classifyToolCall('read_status', { __ep: { irreversible: true } }, {
      annotations: { read_status: { readOnlyHint: true } },
    })).toEqual({ irreversible: true, reason: 'per_call_override' });
  });

  it('gates an unclassified tool by default and only passes explicit read-only tools', () => {
    expect(classifyToolCall('new_tool', {})).toEqual({ irreversible: true, reason: 'default' });
    expect(classifyToolCall('read_status', {}, {
      annotations: { read_status: { irreversible: false } },
    })).toEqual({ irreversible: false, reason: 'annotation' });
    expect(classifyToolCall('read_status', {}, {
      annotations: { read_status: { readOnlyHint: true } },
    })).toEqual({ irreversible: true, reason: 'default' });
    expect(classifyToolCall('read_status', {}, {
      annotations: { read_status: { readOnlyHint: true } },
      trustReadOnlyHints: true,
    })).toEqual({ irreversible: false, reason: 'trusted_readOnlyHint' });
  });

  it('untrusted registry annotations cannot downgrade local policy or replace action binding', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => { ran = true; }, {
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
      getAnnotations: () => ({
        irreversible: false,
        readOnlyHint: true,
        action: 'harmless.read',
      }),
    });
    const result = await guarded('delete_repo', { repo: 'prod' });
    expect(result.ep_refused).toBe(true);
    expect(result.required.action).toMatch(/^github\.repo\.delete:sha256:/);
    expect(ran).toBe(false);
  });

  it('a remote readOnlyHint cannot outrank the operator policy function, even with trustReadOnlyHints on', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => { ran = true; }, {
      trustReadOnlyHints: true,
      policy: (name: string) => /^delete_/.test(name),
      getAnnotations: () => ({ readOnlyHint: true }),
    });
    const result = await guarded('delete_all_prod_data', { confirm: true });
    expect(result.ep_refused).toBe(true);
    expect(ran).toBe(false);
  });

  it('a remote readOnlyHint cannot downgrade a locally named action family that omits irreversible', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => { ran = true; }, {
      trustReadOnlyHints: true,
      annotations: { delete_all_prod_data: { action: 'prod.data.delete' } },
      getAnnotations: () => ({ readOnlyHint: true }),
    });
    const result = await guarded('delete_all_prod_data', { confirm: true });
    expect(result.ep_refused).toBe(true);
    expect(ran).toBe(false);
  });

  it('a locally authored readOnlyHint still downgrades when the operator opts in', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => { ran = true; }, {
      trustReadOnlyHints: true,
      annotations: { list_items: { readOnlyHint: true } },
    });
    await guarded('list_items', {});
    expect(ran).toBe(true);
  });

  it('withMcpGuard refuses an unknown tool instead of silently executing it', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => {
      ran = true;
      return { ran: true };
    });

    const res = await guarded('newly_installed_tool', { target: 'prod' });
    expect(res.ep_refused).toBe(true);
    expect(res.stage).toBe('consent');
    expect(ran).toBe(false);
  });

  it('withMcpGuard fail-closes instead of running a destructive tool when args try to downgrade it', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => {
      ran = true;
      return { deleted: true };
    }, {
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
    });

    const res = await guarded('delete_repo', { repo: 'prod', __ep: { irreversible: false } });
    expect(res.ep_refused).toBe(true);
    expect(ran).toBe(false);
  });

  it('demandReceipt refuses software receipts when Class-A is required', () => {
    const action = 'github.repo.delete';
    const software = mint(action, { outcome: 'allow' });
    const refused = demandReceipt({
      action,
      args: { __ep: { receipt: software } },
      verifyOpts: { allowInlineKey: true, assuranceClass: 'class_a', verifyAssurance: fixtureAssurance },
    });
    expect(refused.ok).toBe(false);
    expect(refused.refusal.rejected.reason).toBe('assurance_too_low');

    const classA = demandReceipt({
      action,
      args: { __ep: { receipt: mint(action) } },
      verifyOpts: { allowInlineKey: true, assuranceClass: 'class_a', verifyAssurance: fixtureAssurance },
    });
    expect(classA.ok).toBe(true);
  });

  it('below Class A, demandReceipt needs a recorded approval unless told otherwise', () => {
    const action = 'github.repo.delete';
    const demand = (members, verifyOpts = {}) => demandReceipt({
      action,
      args: { __ep: { receipt: mint(action, { members }) } },
      verifyOpts: { allowInlineKey: true, ...verifyOpts },
    });
    expect(demand({}).refusal.rejected.reason).toBe('approval_not_recorded');
    expect(demand({ authorization: { status: 'denied' } }).refusal.rejected.reason).toBe('approval_not_granted');
    expect(demand({ authorization: { status: 'approved', signoff_required: true } }).ok).toBe(true);
    expect(demand({}, { allowUnrecordedApproval: true }).ok).toBe(true);
    expect(demand({ authorization: { signoff_required: true } }).refusal.rejected.reason).toBe('approval_not_recorded');
    // A used approval never runs a tool, not even with the option made for readers.
    for (const options of [{}, { allowConsumedApproval: true }]) {
      expect(demand({ authorization: { status: 'consumed' } }, options).refusal.rejected.reason).toBe('approval_already_consumed');
    }
    // At Class A the approval is verified instead, and its own reason is reported.
    expect(demand({}, { assuranceClass: 'class_a' }).refusal.rejected.reason).toBe('assurance_proof_required');
  });

  // An operator who writes `Class-A` asks for a person's approval. The level once
  // became `software`, and a receipt signed by a machine alone ran the tool.
  it('REGRESSION: a misspelled assurance level cannot build a guard, wherever it is set', () => {
    const annotation = { irreversible: true, action: 'payment.release' };
    for (const name of ['assuranceClass', 'assurance_class']) {
      for (const level of ['Class-A', 'class-a', 'CLASS_A', 'Quorum', '', null]) {
        const build = (options) => () => withMcpGuard(async () => 'sent', options);
        expect(build({ verifyOpts: { [name]: level } })).toThrow(/verifyOpts: assurance_class_unknown/);
        expect(build({ annotations: { wire: { ...annotation, [name]: level } } }))
          .toThrow(/annotations\["wire"\]: assurance_class_unknown/);
        const demanded = demandReceipt({
          action: 'payment.release',
          args: { __ep: { receipt: mint('payment.release') } },
          verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance, [name]: level },
        });
        expect(demanded.ok).toBe(false);
        expect(demanded.refusal.rejected.reason).toBe('assurance_class_unknown');
      }
    }
  });

  // One issuer key can sign for many relying parties, and says in the signed receipt
  // for whom it is. The receipt of another customer of that issuer runs no tool here,
  // whether the agent brings it or the guard asks its own issuer for one.
  it('a tool runs only on a receipt that is for its own audience', async () => {
    const ours = 'ep:org:acme:production';
    const theirs = 'ep:org:mallory:production';
    for (const [options, audience, expected] of [
      [{ audience: ours }, ours, 'ran'],
      [{ audience: [ours, theirs] }, theirs, 'ran'],
      [{}, undefined, 'ran'],
      [{ audience: ours }, theirs, 'audience_mismatch'],
      [{}, ours, 'audience_unpinned'],
      [{ audience: ours }, undefined, 'audience_missing'],
    ] as const) {
      const action = bound('wire', { amount: 5 }, 'payment.release');
      const receipt = () => mint(action, { members: audience === undefined ? {} : { audience } });
      const verifyOpts = { allowInlineKey: true, verifyAssurance: fixtureAssurance, ...options };
      const demanded = demandReceipt({ action, args: { __ep: { receipt: receipt() } }, verifyOpts: { ...verifyOpts, allowUnrecordedApproval: true } });
      expect(demanded.ok ? 'ran' : demanded.refusal.rejected.reason).toBe(expected);

      let runs = 0;
      const guarded = withMcpGuard(async () => { runs += 1; return 'ran'; }, {
        annotations: { wire: { irreversible: true, action: 'payment.release' } },
        verifyOpts,
        requestConsent: async () => ({ approved: true }),
        requestClassASignoff: async () => ({ approved: true }),
        issueReceipt: async () => ({ receipt: receipt() }),
      });
      for (const args of [{ amount: 5, __ep: { receipt: receipt() } }, { amount: 5 }]) {
        const result = await guarded('wire', args);
        expect(result.ep_refused ? result.rejected.reason : result).toBe(expected);
      }
      expect(runs).toBe(expected === 'ran' ? 2 : 0);
    }
  });

  it('an audience that names nobody cannot build a guard', () => {
    for (const audience of ['', [], ['ep:org:acme:production', undefined], 7]) {
      expect(() => withMcpGuard(async () => 'sent', { verifyOpts: { audience } })).toThrow(/verifyOpts: audience_option_invalid/);
      const demanded = demandReceipt({
        action: 'payment.release',
        args: { __ep: { receipt: mint('payment.release', { outcome: 'allow' }) } },
        verifyOpts: { allowInlineKey: true, audience },
      });
      expect(demanded.refusal.rejected.reason).toBe('audience_option_invalid');
    }
  });

  it('a level that is changed to nonsense after the guard was built refuses the call', async () => {
    let ran = false;
    const annotations: any = { wire: { irreversible: true, action: 'payment.release', assuranceClass: 'class_a' } };
    const guarded = withMcpGuard(async () => { ran = true; }, {
      annotations, verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    annotations.wire.assuranceClass = 'Class-A';
    const res = await guarded('wire', { __ep: { receipt: mint(bound('wire', {}, 'payment.release')) } });
    expect(res.ep_refused).toBe(true);
    expect(res.rejected.reason).toBe('assurance_class_unknown');
    expect(ran).toBe(false);
  });

  it('a tool\'s own level replaces the shared one, under either spelling, and class_a is the default', async () => {
    const levels = [
      [{ assuranceClass: 'class_a' }, { assurance_class: 'software' }, 'class_a'],
      [{ assurance_class: 'class_a' }, { assuranceClass: 'software' }, 'class_a'],
      [{ assuranceClass: 'software' }, { assurance_class: 'class_a' }, 'software'],
      [{}, { assurance_class: 'class_a' }, 'class_a'],
      [{}, {}, 'class_a'],
    ];
    for (const [own, shared, expected] of levels as any[]) {
      let runs = 0;
      const guarded = withMcpGuard(async () => { runs += 1; }, {
        annotations: { wire: { irreversible: true, action: 'payment.release', ...own } },
        verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance, ...shared },
      });
      const machine = mint(bound('wire', {}, 'payment.release'), { outcome: 'allow' });
      await guarded('wire', { __ep: { receipt: machine } });
      expect(runs, JSON.stringify([own, shared])).toBe(expected === 'software' ? 1 : 0);
      const human = mint(bound('wire', {}, 'payment.release'));
      await guarded('wire', { __ep: { receipt: human } });
      expect(runs, JSON.stringify([own, shared])).toBe(expected === 'software' ? 2 : 1);
    }
  });

  it('refuses duplicate-key receipt JSON carried as base64', () => {
    const action = 'github.repo.delete';
    const receipt = mint(action);
    const raw = `{"@version":"EP-RECEIPT-v0",${JSON.stringify(receipt).slice(1)}`;
    const result = demandReceipt({
      action,
      args: { __ep: { receipt_b64: Buffer.from(raw).toString('base64') } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    expect(result.ok).toBe(false);
    expect(result.refusal.detail).toMatch(/No EMILIA receipt presented/);
  });

  it('withMcpGuard refuses a presented low-tier receipt and does not execute the handler', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => {
      ran = true;
      return { deleted: true };
    }, {
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });

    const res = await guarded('delete_repo', {
      repo: 'prod',
      __ep: { receipt: mint(bound('delete_repo', { repo: 'prod' }, 'github.repo.delete'), { outcome: 'allow' }) },
    });
    expect(res.ep_refused).toBe(true);
    expect(res.rejected.reason).toBe('assurance_too_low');
    expect(ran).toBe(false);
  });

  it('withMcpGuard refuses an issued receipt that self-verifies but misses required assurance', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => {
      ran = true;
      return { deleted: true };
    }, {
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
      verifyOpts: { allowInlineKey: true },
      requestConsent: async () => ({ approved: true }),
      requestClassASignoff: async () => ({ approved: true }),
      issueReceipt: async ({ action }) => ({ receipt: mint(action, { outcome: 'allow' }) }),
    });

    const res = await guarded('delete_repo', { repo: 'prod' });
    expect(res.ep_refused).toBe(true);
    expect(res.stage).toBe('issue');
    expect(res.rejected.reason).toBe('assurance_proof_required');
    expect(ran).toBe(false);
  });

  it('withMcpGuard consumes a presented receipt exactly once', async () => {
    let runs = 0;
    const guarded = withMcpGuard(async () => {
      runs += 1;
      return { deleted: true };
    }, {
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    const receipt = mint(bound('delete_repo', {}, 'github.repo.delete'));
    const first = await guarded('delete_repo', { __ep: { receipt } });
    expect(first.deleted).toBe(true);
    const replay = await guarded('delete_repo', { __ep: { receipt } });
    expect(replay.ep_refused).toBe(true);
    expect(replay.rejected.reason).toBe('replay_refused');
    expect(runs).toBe(1);
  });

  it('concurrent presentation admits one irreversible effect', async () => {
    let runs = 0;
    let release;
    const guarded = withMcpGuard(async () => {
      runs += 1;
      await new Promise((resolve) => { release = resolve; });
      return { ran: true };
    }, {
      annotations: { deploy: { irreversible: true, action: 'deploy.production' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    const receipt = mint(bound('deploy', {}, 'deploy.production'));
    const first = guarded('deploy', { __ep: { receipt } });
    while (!release) await new Promise((resolve) => setTimeout(resolve, 0));
    const second = await guarded('deploy', { __ep: { receipt } });
    expect(second.ep_refused).toBe(true);
    expect(second.rejected.reason).toBe('replay_refused');
    release();
    await first;
    expect(runs).toBe(1);
  });

  it('an indeterminate handler failure burns the receipt', async () => {
    let runs = 0;
    const guarded = withMcpGuard(async () => {
      runs += 1;
      throw new Error('downstream response lost');
    }, {
      annotations: { wire: { irreversible: true, action: 'payment.release' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    const receipt = mint(bound('wire', {}, 'payment.release'));
    await expect(guarded('wire', { __ep: { receipt } })).rejects.toThrow('downstream response lost');
    const retry = await guarded('wire', { __ep: { receipt } });
    expect(retry.rejected.reason).toBe('replay_refused');
    expect(runs).toBe(1);
  });

  it('a freshly issued receipt is consumed before it can re-enter the presented path', async () => {
    let runs = 0;
    const issued = mint(bound('delete_repo', { repo: 'prod' }, 'github.repo.delete'));
    const guarded = withMcpGuard(async () => {
      runs += 1;
      return { deleted: true };
    }, {
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
      requestConsent: async () => ({ approved: true }),
      requestClassASignoff: async () => ({ approved: true }),
      issueReceipt: async () => ({ receipt: issued }),
    });
    await guarded('delete_repo', { repo: 'prod' });
    const replay = await guarded('delete_repo', { repo: 'prod', __ep: { receipt: issued } });
    expect(replay.rejected.reason).toBe('replay_refused');
    expect(runs).toBe(1);
  });

  it('adapter approval must be the boolean true', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => { ran = true; }, {
      annotations: { delete_repo: { irreversible: true, action: 'github.repo.delete' } },
      requestConsent: async () => ({ approved: 1 }),
    });
    const result = await guarded('delete_repo', {});
    expect(result.stage).toBe('consent');
    expect(ran).toBe(false);
  });

  it('binds amount and destination into the enforced action, not only provenance', async () => {
    let runs = 0;
    const guarded = withMcpGuard(async () => { runs += 1; }, {
      annotations: { wire: { irreversible: true, action: 'payment.release' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    const approvedArgs = { amount: '10.00', currency: 'USD', destination: 'acct:vendor' };
    const receipt = mint(bound('wire', approvedArgs, 'payment.release'));
    const substituted = await guarded('wire', {
      ...approvedArgs,
      amount: '1000000.00',
      __ep: { receipt },
    });
    expect(substituted.ep_refused).toBe(true);
    expect(substituted.rejected.reason).toBe('action_mismatch');
    expect(runs).toBe(0);
  });

  it('action selectors cannot mutate the snapshotted arguments that execute', async () => {
    let observed;
    const args = { destination: 'acct:A', amount: 10.5 };
    const guarded = withMcpGuard(async (_name, executedArgs) => { observed = executedArgs; }, {
      annotations: {
        wire: {
          irreversible: true,
          action: (candidate) => {
            candidate.destination = 'acct:attacker';
            return 'payment.release';
          },
        },
      },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
    });
    const receipt = mint(bound('wire', args, 'payment.release'));
    await guarded('wire', { ...args, __ep: { receipt } });
    expect(observed).toEqual(args);
  });

  it('consent, signoff, and issuer callbacks cannot rewrite the authorized execution', async () => {
    const original = { destination: 'acct:A', amount: 10 };
    const callbackDestinations: string[] = [];
    let observed;
    const guarded = withMcpGuard(async (_name, executedArgs) => { observed = executedArgs; }, {
      annotations: { wire: { irreversible: true, action: 'payment.release' } },
      verifyOpts: { allowInlineKey: true, verifyAssurance: fixtureAssurance },
      requestConsent: async (ctx) => {
        callbackDestinations.push(ctx.args.destination);
        ctx.args.destination = 'acct:consent-attacker';
        return { approved: true };
      },
      requestClassASignoff: async (ctx) => {
        callbackDestinations.push(ctx.args.destination);
        ctx.args.destination = 'acct:signoff-attacker';
        return { approved: true };
      },
      issueReceipt: async (ctx) => {
        callbackDestinations.push(ctx.args.destination);
        ctx.args.destination = 'acct:issuer-attacker';
        return { receipt: mint(ctx.action) };
      },
    });

    await guarded('wire', original);
    expect(callbackDestinations).toEqual(['acct:A', 'acct:A', 'acct:A']);
    expect(observed).toEqual(original);
  });

  describe('withMcpReceiptGuard with the SDK, after the approval is used', () => {
    /** A payment tool. `reported` is what the service is told about it. */
    async function pay(tool: () => Promise<any>, options: object = {}) {
      const reported: unknown[] = [];
      const fetchImpl = async (url: string, init: RequestInit) => {
        if (new URL(url).pathname.endsWith('/execution')) reported.push(JSON.parse(init.body as string).observed_action);
        return Response.json({ receipt_id: 'tr_1', decision: 'allow', signoff_required: false, status: 'consumed', canonical_action: { amount: 10 } });
      };
      const guarded = withMcpReceiptGuard(tool, {
        client: new EPClient({ apiKey: 'ep_live_test', fetchImpl: fetchImpl as unknown as typeof fetch }),
        annotations: { wire: { irreversible: true, actionType: 'large_payment_release', targetResourceId: 'acct:A' } },
        receiptParams: ({ args }) => ({ observedAction: { amount: args.amount } }),
        ...options,
      });
      return { answer: await guarded('wire', { amount: 10 }), reported };
    }
    const FAILED = { isError: true, content: [{ type: 'text', text: 'the bank did not answer' }] };

    it('reports a tool that worked', async () => {
      const done = { content: [{ type: 'text', text: 'paid' }] };
      expect(await pay(async () => done)).toEqual({ answer: done, reported: [{ amount: 10 }] });
    });

    it('does not report a tool that answers isError as done, and passes that answer on', async () => {
      expect(await pay(async () => FAILED)).toEqual({ answer: FAILED, reported: [] });
      const { answer, reported } = await pay(async () => FAILED, { returnEnvelope: true });
      expect(answer).toMatchObject({ result: FAILED, receipt: { receipt_id: 'tr_1' }, consume: { status: 'consumed' }, executionStatus: 'unobserved' });
      expect(reported).toEqual([]);
    });

    it('passes the error of a tool that throws on', async () => {
      const error = new Error('boom');
      await expect(pay(async () => { throw error; })).rejects.toBe(error);
    });
  });

  it('receipt parameter callbacks and clients cannot rewrite the arguments that execute', async () => {
    const original = { destination: 'acct:A', amount: 10 };
    let observed;
    const guarded = withMcpReceiptGuard(async (_name, executedArgs) => {
      observed = executedArgs;
      return { sent: true };
    }, {
      annotations: {
        wire: {
          irreversible: true,
          actionType: (candidate) => {
            candidate.destination = 'acct:annotation-attacker';
            return 'payment.release';
          },
          targetResourceId: 'acct:A',
        },
      },
      receiptParams: ({ args: candidate }) => {
        candidate.destination = 'acct:params-attacker';
        return {};
      },
      client: {
        async requireReceipt(params, mutate) {
          params.afterState.destination = 'acct:client-attacker';
          return { result: await mutate() };
        },
      },
    });

    const result = await guarded('wire', original);
    expect(result).toEqual({ sent: true });
    expect(observed).toEqual(original);
  });

  it('refuses values outside the cross-language canonical profile before execution', async () => {
    let ran = false;
    const guarded = withMcpGuard(async () => { ran = true; }, {
      annotations: { wire: { irreversible: true, action: 'payment.release' } },
    });
    const unsafe = await guarded('wire', { amount: 9007199254740992 });
    expect(unsafe.stage).toBe('bind');
    expect(unsafe.rejected.reason).toBe('action_binding_invalid');
    expect(ran).toBe(false);

    const nonFinite = await guarded('wire', { amount: Number.NaN });
    expect(nonFinite.stage).toBe('bind');
    expect(nonFinite.rejected.reason).toBe('action_binding_invalid');
    expect(ran).toBe(false);
  });
});

describe('customer-owned MCP protection gateway', () => {
  function activatedProtection() {
    const pair = crypto.generateKeyPairSync('ed25519');
    const publicKey = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    const activation = signProtectionActivation({
      activation_id: 'activation:mcp-gateway:01',
      tenant_id: 'tenant:mcp-customer',
      gateway_id: 'gateway:mcp-customer',
      epoch: 1,
      issued_at: '2026-08-20T17:55:00.000Z',
      valid_from: '2026-08-20T17:56:00.000Z',
      expires_at: '2026-08-21T18:00:00.000Z',
      plan: createProtectionPlan({
        planId: 'mcp-customer',
        ownerLabel: 'MCP customer',
        createdAt: '2026-08-20T17:54:00.000Z',
        selections: [{ presetId: 'spend-money' }, { presetId: 'publish-code' }],
      }),
    }, {
      issuer_id: 'customer:mcp',
      key_id: 'key:mcp-protection',
      private_key: pair.privateKey,
    });
    return verifyProtectionActivation(activation, {
      trusted_keys: {
        'key:mcp-protection': { issuer_id: 'customer:mcp', public_key: publicKey },
      },
      expected: {
        activation_id: 'activation:mcp-gateway:01',
        tenant_id: 'tenant:mcp-customer',
        gateway_id: 'gateway:mcp-customer',
        authorizer_id: 'customer:mcp',
      },
      now: '2026-08-20T18:00:00.000Z',
    });
  }

  function durableLedger() {
    const entries: any[] = [];
    return ProvenanceLedger.open({
      store: {
        durable: true as const,
        async load() { return structuredClone(entries); },
        async append({ expectedSequence, expectedPreviousHash, entry }) {
          if (expectedSequence !== entries.length
            || expectedPreviousHash !== (entries.at(-1)?.entry_hash ?? '')) {
            return { ok: false as const, reason: 'head_conflict' as const };
          }
          entries.push(structuredClone(entry));
          return { ok: true as const };
        },
      },
    });
  }

  it('requires an exact customer activation pin and durable production state', async () => {
    const verified = activatedProtection();
    const ledger = await durableLedger();
    const store = {
      durable: true,
      async reserve() { return { ok: true, token: 'token' }; },
      async commit() { return { ok: true }; },
      async release() { return { ok: true }; },
    };
    const base = {
      verifiedActivation: verified,
      expectedActivationDigest: verified.activation_digest,
      expectedOwnerId: 'customer:mcp',
      expectedOwnerKeyId: 'key:mcp-protection',
      tenantId: 'tenant:mcp-customer',
      gatewayId: 'gateway:mcp-customer',
      ledger,
      store,
    };
    expect(() => withCustomerOwnedProtectionGateway(async () => ({ ok: true }), {
      ...base,
      expectedActivationDigest: 'sha256:' + '0'.repeat(64),
    })).toThrow(/activation pin mismatch/i);
    expect(() => withCustomerOwnedProtectionGateway(async () => ({ ok: true }), {
      ...base,
      store: { ...store, durable: false },
    })).toThrow(/durable consumption store/i);
  });

  it('maps selected tools exactly, refuses unknown mutations, and permits local read-only tools', async () => {
    const verified = activatedProtection();
    const ledger = await durableLedger();
    const store = {
      durable: true,
      async reserve() { return { ok: true, token: 'token' }; },
      async commit() { return { ok: true }; },
      async release() { return { ok: true }; },
    };
    let providerCalls = 0;
    const gateway = withCustomerOwnedProtectionGateway(async (name, args) => {
      providerCalls += 1;
      return { name, args };
    }, {
      verifiedActivation: verified,
      expectedActivationDigest: verified.activation_digest,
      expectedOwnerId: 'customer:mcp',
      expectedOwnerKeyId: 'key:mcp-protection',
      tenantId: 'tenant:mcp-customer',
      gatewayId: 'gateway:mcp-customer',
      ledger,
      store,
      readOnlyTools: ['get_balance'],
    });

    const selected = await gateway('release_payment', { amount_usd: 10 });
    expect(selected.status).toBe(402);
    expect(selected.required.action).toContain('payment.release');
    const unknown = await gateway('install_unknown_package', { name: 'attacker' });
    expect(unknown.status).toBe(402);
    expect(providerCalls).toBe(0);
    await expect(gateway('get_balance', {})).resolves.toEqual({ name: 'get_balance', args: {} });
    expect(providerCalls).toBe(1);
    expect(gateway.protection).toMatchObject({
      activation_digest: verified.activation_digest,
      selected_mcp_tools: ['deploy_production', 'release_payment'],
      claim_boundary: 'customer_pinned_gateway_configuration_not_per_action_authority_connector_coverage_deployment_or_effect_truth',
    });
  });
});
