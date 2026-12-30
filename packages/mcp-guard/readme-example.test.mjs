// SPDX-License-Identifier: Apache-2.0
// Runs the README's `withMcpGuard` example as it is written, with stand-ins for
// the services it names. The example once let unknown tools through, so what it
// does with a tool its author never listed is part of what we publish.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const README = readFileSync(new URL('./README.md', import.meta.url), 'utf8');
const [example] = [...README.matchAll(/```js\n([\s\S]*?)```/g)]
  .map((match) => match[1])
  .filter((code) => code.includes('withMcpGuard(handleTool, {') && code.includes('verifyOpts:'));

/** Turn the example's import lines into dynamic imports of the packages here. */
function runnable(code, names) {
  const body = code.replace(
    /import \{([\s\S]*?)\} from '([^']+)';/g,
    (_match, imported, from) => `const {${imported}} = await load('${from}');`,
  );
  const AsyncFunction = (async () => {}).constructor;
  return new AsyncFunction('load', ...names, `${body}\nreturn guardedHandleTool;`);
}

test('the README example guards every tool it does not mark as harmless', async () => {
  assert.ok(example, 'README must contain the withMcpGuard example');
  const ran = [];
  const stand_ins = {
    process: { env: { EMILIA_ISSUER_PUBKEY: 'issuer-key', EMILIA_AUDIENCE: 'ep:org:acme:production' } },
    pgPool: {
      query: async () => ({ rowCount: 1, rows: [{ result: { ok: true, entries: [], head_sequence: -1, head_hash: '' } }] }),
    },
    durableReceiptStore: { reserve: async () => true, commit: async () => true, release: async () => true },
    ENROLLED_APPROVER_KEYS: {},
    HIGH_RISK_TOOL_QUORUM_POLICY: {},
    askUser: async () => false,
    webauthnAssert: async () => false,
    epHost: { mint: async () => null },
    handleTool: async (name) => { ran.push(name); return { ok: true }; },
    name: 'search_entities',
    args: {},
    request: { params: {} },
  };
  const guardedHandleTool = await runnable(example, Object.keys(stand_ins))(
    () => import('./index.js'),
    ...Object.values(stand_ins),
  );
  assert.deepEqual(ran, ['search_entities'], 'the tool the example marks harmless runs');

  for (const tool of ['release_payment', 'delete_record', 'wire_funds', 'send_payment', 'refund_customer', 'drop_table']) {
    const refused = await guardedHandleTool(tool, { amount: 1 });
    assert.equal(refused.ep_refused, true, tool);
  }
  assert.deepEqual(ran, ['search_entities'], 'no other tool ran without a receipt');
});
