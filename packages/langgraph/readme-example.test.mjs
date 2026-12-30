// SPDX-License-Identifier: Apache-2.0
// Runs the README example as it is written. It once resumed the graph through
// `input`, which LangGraph takes as a new start: the receipt was used up and the
// approved action never ran.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { bindLangGraphAction } from './index.js';

const README = readFileSync(new URL('./README.md', import.meta.url), 'utf8');
const [example] = [...README.matchAll(/```js\n([\s\S]*?)```/g)].map((match) => match[1]);

async function runExample(decision) {
  const resumed = [];
  const asked = [];
  const interrupt = { id: 'interrupt-1', value: { action_request: { action: 'wire', args: { amount: 5 } } } };
  const standIns = {
    load: async () => ({
      bindLangGraphAction,
      createLangGraphApprovalAdapter: () => ({ resolve: async (...args) => { asked.push(args); return decision; } }),
    }),
    langGraphThread: { thread_id: 'thread-1' },
    langGraphInterrupt: interrupt,
    interrupt,
    inboxResponse: [{ type: 'accept', args: null }],
    receipt: {},
    assistantId: 'assistant-1',
    client: { runs: { wait: async (...args) => { resumed.push(args); } } },
    ISSUER_SPKI_B64URL: 'issuer-key',
    MY_AUDIENCE: 'ep:org:acme:production',
    ENROLLED_APPROVER_KEYS: {},
    durableAtomicReceiptStore: {},
  };
  const body = example.replace(/import \{([\s\S]*?)\} from '[^']+';/, 'const {$1} = await load();');
  const AsyncFunction = (async () => {}).constructor;
  await new AsyncFunction(...Object.keys(standIns), body)(...Object.values(standIns));
  return { resumed, asked };
}

test('the README example resumes the interrupted run with the answer of the adapter', async () => {
  const response = { type: 'accept', args: { action: 'wire', args: { amount: 5 } } };
  const { resumed, asked } = await runExample({ decision: 'resume', response });
  assert.deepEqual(resumed, [['thread-1', 'assistant-1', { command: { resume: [response] } }]]);
  assert.deepEqual(asked[0][3], { threadId: 'thread-1', interruptId: 'interrupt-1' });
});

test('the README example resumes nothing when the adapter refuses', async () => {
  for (const decision of ['reject', 'reauthorize']) {
    assert.deepEqual((await runExample({ decision })).resumed, []);
  }
});
