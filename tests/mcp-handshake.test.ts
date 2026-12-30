// SPDX-License-Identifier: Apache-2.0
/**
 * A handshake between two agents that have only the MCP tools, end to end: the bundle as
 * it ships, over the MCP protocol, against the real route handlers. A handshake can be
 * verified once, so a tool that leaves something out destroys it.
 *
 * What the service gets and answers is also compared with openapi.yaml.
 */
import crypto from 'node:crypto';
import { describe, expect, it, type TestContext } from 'vitest';
import { apiDescription } from './helpers/api-description.js';
import { startAgent, startLine } from './helpers/mcp-agent.js';
import { add, functions, signUp, startService, tables } from './helpers/trust-receipt-service.js';

const API_DESCRIPTION = apiDescription('openapi.yaml', /^\/api\/handshake/);

// ── What the handshake migrations add to the stand-in database ───────────────

for (const table of ['handshakes', 'handshake_parties', 'handshake_presentations', 'handshake_bindings', 'handshake_results', 'handshake_policies', 'protocol_events']) tables[table] = [];
const of = (table: string, handshake_id: string) => tables[table].filter((row) => row.handshake_id === handshake_id);

Object.assign(functions, {
  create_handshake_atomic(args) {
    const handshake_id = crypto.randomUUID();
    add('handshakes', {
      handshake_id, mode: args.p_mode, policy_id: args.p_policy_id, policy_version: args.p_policy_version, policy_version_number: args.p_policy_version_number,
      action_type: args.p_action_type, resource_ref: args.p_resource_ref, intent_ref: args.p_intent_ref, interaction_id: args.p_interaction_id,
      action_hash: args.p_action_hash, policy_hash: args.p_policy_hash, status: 'initiated',
    });
    add('handshake_parties', ...args.p_parties.map((party: object) => ({ ...party, handshake_id, verified_status: 'pending' })));
    add('handshake_bindings', { ...args.p_binding, handshake_id, consumed_at: null });
    return { data: { handshake_id }, error: null };
  },
  present_handshake_writes(args) {
    // The columns have the names of the arguments, without "p_".
    const row = Object.fromEntries(Object.entries(args).map(([name, value]) => [name.slice(2), value]));
    add('handshake_presentations', { id: crypto.randomUUID(), ...row, verified_at: args.p_verified ? new Date().toISOString() : null });
    of('handshakes', args.p_handshake_id)[0].status = 'pending_verification';
    return { data: of('handshake_presentations', args.p_handshake_id).at(-1), error: null };
  },
  load_verify_context: ({ p_handshake_id: id }) => ({
    data: { handshake: of('handshakes', id)[0], parties: of('handshake_parties', id), presentations: of('handshake_presentations', id), binding: of('handshake_bindings', id)[0] },
    error: null,
  }),
  /** Migration 20261230070000: every outcome ends the handshake, and only an accepted one uses the binding up. */
  verify_handshake_writes(args) {
    const [handshake] = of('handshakes', args.p_handshake_id);
    if (!['initiated', 'pending_verification'].includes(handshake.status)) return { data: null, error: { code: 'P0004', message: 'INVALID_STATE_TRANSITION' } };
    handshake.status = args.p_new_status;
    add('handshake_results', {
      handshake_id: args.p_handshake_id, outcome: args.p_outcome, reason_codes: args.p_reason_codes,
      assurance_achieved: args.p_assurance_achieved, evaluated_at: new Date().toISOString(),
    });
    if (args.p_consume_binding) of('handshake_bindings', args.p_handshake_id)[0].consumed_at = new Date().toISOString();
    return { data: { ok: true }, error: null };
  },
} satisfies typeof functions);

const POLICY = {
  policy_id: crypto.randomUUID(), policy_key: 'supplier-check', version: 3, name: 'Supplier check', mode: 'mutual', status: 'active',
  rules: { required_parties: { initiator: { required_claims: ['legal_entity'], allow_self_asserted: true }, responder: { allow_self_asserted: true } } },
};
add('handshake_policies', POLICY);

// ── Two agents, and the handshake one of them starts ─────────────────────────

/** `values` is what the first agent was told to keep for the verification. */
async function startedHandshake(test: TestContext) {
  const service = await startService();
  const line = await startLine(test, service.url);
  test.onTestFinished(() => {
    service.stop();
    expect(service.exchanges.flatMap(API_DESCRIPTION)).toEqual([]);
  });
  const [buyer, supplier] = await Promise.all([signUp('ep:approver:one'), signUp('ep:approver:two')]);
  const [first, second] = await Promise.all([buyer, supplier].map(({ apiKey }) => (
    startAgent(test, { EP_BASE_URL: line.url, EP_API_KEY: apiKey, EP_INCLUDE_PROTOCOL_TOOLS: 'true' }))));

  const parties = [{ entity_ref: buyer.agentId, role: 'initiator' }, { entity_ref: supplier.agentId, role: 'responder' }];
  const start = (policy_id: string) => first.use('ep_initiate_handshake', { mode: 'mutual', policy_id, parties });
  const started = await start(POLICY.policy_id);
  const told = (name: string) => new RegExp(`^${name}: +(\\S+)$`, 'm').exec(started)![1];
  const handshake_id = told('Handshake ID');
  return {
    line, start, started, buyer, supplier, handshake_id,
    present: async () => {
      const presentation = { handshake_id, presentation_type: 'self_asserted', claims: { legal_entity: 'Example Ltd' } };
      return [await first.use('ep_add_presentation', { ...presentation, party_role: 'initiator' }), await second.use('ep_add_presentation', { ...presentation, party_role: 'responder' })];
    },
    values: { nonce: told('nonce'), action_hash: told('action_hash'), policy_hash: told('policy_hash'), payload: {} },
    verify: (values: Record<string, unknown>) => first.use('ep_verify_handshake', { handshake_id, ...values }),
    look: () => second.use('ep_get_handshake', { handshake_id }),
    verifications: () => service.exchanges.filter(({ request }) => request.endsWith('/verify')),
  };
}

describe.concurrent('a handshake with the MCP tools alone', { timeout: 60_000 }, () => {
  it('can be started, presented to by both parties, and verified', async (test) => {
    const handshake = await startedHandshake(test);
    expect(handshake.started).toMatch(new RegExp(`^Parties: +${handshake.buyer.agentId} \\(initiator\\), ${handshake.supplier.agentId} \\(responder\\)$`, 'm'));
    for (const answer of await handshake.present()) {
      expect(answer).toMatch(/^Presentation ID: [0-9a-f-]{36}$/m);
      expect(answer).toMatch(/^Verified: +no \(self_asserted\)$/m);
    }
    expect(await handshake.look()).toMatch(/\(initiator\) — presented\n.*\(responder\) — presented/);

    const answer = await handshake.verify(handshake.values);
    expect(answer).toMatch(/^Result: +✓ ACCEPTED$/m);
    expect(answer).toMatch(/^The handshake is closed\.$/m);
    expect(handshake.verifications()).toMatchObject([{ status: 200, sent: handshake.values, answer: { outcome: 'accepted' } }]);
    expect(await handshake.look()).toMatch(/^Status: +verified$[^]*^Result: accepted$/m);
  });

  it('lists the policies there are when the policy is not named by its ID', async (test) => {
    const { start } = await startedHandshake(test);
    expect(await start('standard')).toBe('NOT STARTED — policy_id must be the UUID of a handshake policy. The active ones:\n'
      + `  ${POLICY.policy_id}  supplier-check, version 3, mode mutual: Supplier check`);
  });

  it('sends nothing while a value is missing, and leaves the handshake open', async (test) => {
    const handshake = await startedHandshake(test);
    await handshake.present();
    const { payload, nonce, ...hashes } = handshake.values;
    for (const incomplete of [hashes, { ...hashes, nonce: '', payload: '{}' }]) {
      expect(await handshake.verify(incomplete)).toMatch(/^NOT VERIFIED — nothing was sent, because this is missing: nonce, payload\./);
    }
    expect(handshake.verifications()).toEqual([]);
    expect(await handshake.verify(handshake.values)).toMatch(/ACCEPTED/);
  });

  it('calls a rejection a rejection, and says that it is final', async (test) => {
    const handshake = await startedHandshake(test);
    await handshake.present();
    const answer = await handshake.verify({ ...handshake.values, nonce: 'another' });
    expect(answer).toMatch(/^Result: +✗ REJECTED\nReasons:\n {2}nonce_mismatch\nThe handshake is closed\. To try again, start a new one\.$/m);
    expect(await handshake.look()).toMatch(/^Status: +rejected$/m);
  });

  it('does not call an accepted handshake rejected when it is verified again', async (test) => {
    const handshake = await startedHandshake(test);
    await handshake.present();
    await handshake.verify(handshake.values);
    const answer = await handshake.verify({ ...handshake.values, nonce: 'another' });
    expect(answer).toMatch(/binding_already_consumed\nIt was accepted before\. ep_get_handshake shows that result\./);
    expect(answer).not.toMatch(/start a new one/);
  });

  it('passes the reason of a refusal on', async (test) => {
    const handshake = await startedHandshake(test);
    const stranger = await startAgent(test, { EP_BASE_URL: handshake.line.url, EP_API_KEY: (await signUp('ep:approver:three')).apiKey });
    expect(await stranger.use('ep_get_handshake', { handshake_id: handshake.handshake_id }))
      .toMatch(/^Error: .*Only parties to the handshake may view it$/);
  });

  it('says where to look when no answer comes', async (test) => {
    const handshake = await startedHandshake(test);
    await handshake.present();
    handshake.line.cut = 'after';
    expect(await handshake.verify(handshake.values)).toMatch(/^NOT CONFIRMED — the handshake may have been verified: .*\nep_get_handshake shows whether it was, and the result\./);
    handshake.line.cut = null;
    expect(await handshake.look()).toMatch(/^Result: accepted$/m);
  });
});
