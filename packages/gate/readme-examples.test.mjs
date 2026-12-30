// SPDX-License-Identifier: Apache-2.0
// Runs the README's examples as they are written. The first web example once
// showed a route that no manifest entry named, and Gate let every payment
// through. What an example does is part of what we publish, so it is tested.
//
// Only two things are replaced: package names resolve to this checkout, and the
// services an example names (a store, a payment system, a client) are stand-ins.
//
// The payment examples run twice: with receipts of an issuer of your own, and with a
// genuine approval of the EMILIA hosted service (see hosted-approval.test.ts).
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { canonicalize, MemoryConsumptionStore } from './index.js';

const README = readFileSync(new URL('./README.md', import.meta.url), 'utf8');
const { name: PACKAGE, exports: EXPORTS } = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
const AsyncFunction = (async () => {}).constructor;

/** The n-th js block under a heading, exactly as the README shows it. */
function exampleUnder(heading, index = 0) {
  const start = README.indexOf(`\n${heading}\n`);
  assert.notEqual(start, -1, `README has no heading "${heading}"`);
  const level = heading.match(/^#+/)[0];
  const rest = README.slice(start + heading.length + 2);
  const end = rest.search(new RegExp(`^#{1,${level.length}} `, 'm'));
  const blocks = [...(end === -1 ? rest : rest.slice(0, end)).matchAll(/```js\n([\s\S]*?)```/g)];
  assert.ok(blocks[index], `README has no js example ${index + 1} under "${heading}"`);
  return blocks[index][1];
}

/** Run an example. `keep` names the variables a test wants back. */
async function runExample(code, standIns, keep = []) {
  const load = async (specifier) => {
    if (Object.hasOwn(standIns.modules ?? {}, specifier)) return standIns.modules[specifier];
    const subpath = specifier === PACKAGE ? '.' : specifier.replace(PACKAGE, '.');
    const target = EXPORTS[subpath];
    assert.ok(target, `${specifier} is not an export of ${PACKAGE}`);
    return import(new URL(typeof target === 'string' ? target : target.import, import.meta.url));
  };
  const body = code
    .replace(/^import \{([^}]*)\} from '([^']+)';$/gm, "const {$1} = await __load('$2');")
    .replace(/^import (\w+) from '([^']+)';$/gm, "const $1 = (await __load('$2')).default;");
  const { modules: _modules, ...values } = standIns;
  const run = new AsyncFunction('__load', ...Object.keys(values), `${body}\nreturn { ${keep.join(', ')} };`);
  return run(load, ...Object.values(values));
}

// --- one trusted issuer, and one person who signs at the README's web address ---
const RP_ID = 'emiliaprotocol.ai';
const ORIGIN = 'https://www.emiliaprotocol.ai';
const APPROVER = 'ep:approver:cfo';
const AUDIENCE = 'ep:org:acme:production';
const issuer = crypto.generateKeyPairSync('ed25519');
const passkey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const spki = (key) => key.export({ type: 'spki', format: 'der' }).toString('base64url');
const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest();

/** A receipt for `audience` in which the named person approved exactly `action`. */
function approvedReceipt(action, audience = AUDIENCE) {
  const context = {
    approver: APPROVER,
    decision: 'approved',
    action_hash: `sha256:${sha256(canonicalize(action)).toString('hex')}`,
    issued_at: new Date(Date.now() - 1000).toISOString(),
    expires_at: new Date(Date.now() + 300_000).toISOString(),
  };
  const clientData = Buffer.from(JSON.stringify({
    type: 'webauthn.get', challenge: sha256(canonicalize(context)).toString('base64url'), origin: ORIGIN,
  }));
  const authData = Buffer.concat([sha256(RP_ID), Buffer.from([0x05, 0, 0, 0, 1])]);
  const payload = {
    receipt_id: `rcpt_${crypto.randomUUID()}`,
    subject: 'agent:finance',
    created_at: new Date().toISOString(),
    audience,
    claim: { ...action, outcome: 'allow_with_signoff', approver: APPROVER },
    approver_key_id: 'cfo-passkey',
    signoff: {
      context,
      webauthn: {
        authenticator_data: authData.toString('base64url'),
        client_data_json: clientData.toString('base64url'),
        signature: crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), passkey.privateKey)
          .toString('base64url'),
      },
    },
  };
  const value = crypto.sign(null, Buffer.from(canonicalize(payload)), issuer.privateKey).toString('base64url');
  return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}

/** The README says production needs a durable store, so the stand-in claims to be one. */
class SharedStore extends MemoryConsumptionStore {
  durable = true;
  ownershipFenced = true;
  permanentConsumption = true;
}
const HOSTED = JSON.parse(readFileSync(new URL('./fixtures/hosted-approvals.json', import.meta.url), 'utf8'));
const APPROVED = HOSTED.acme.receipt.payload.claim.canonical_action;
/** The payment of the README, as the payment system describes it. */
const PAYMENT = {
  action_type: 'payment.release', amount_usd: 40000, currency: 'USD',
  payment_instruction_id: 'pi_123', beneficiary_account_hash: APPROVED.beneficiary_account_hash,
};
const NAMED = { ...PAYMENT, counterparty_name: APPROVED.counterparty_name };

/** Who approves: what the README tells you to fill in, one approval of PAYMENT, and the same one for somebody else. */
const OWN_ISSUER = {
  name: 'an issuer of your own',
  clock() {},
  pins: () => ({
    ISSUER_PUBKEY_B64U: spki(issuer.publicKey),
    MY_AUDIENCE: AUDIENCE,
    ENROLLED_APPROVER_KEYS: { 'cfo-passkey': { approver_id: APPROVER, key_class: 'A', public_key: spki(passkey.publicKey) } },
    BENEFICIARY_ACCOUNT_HASH: PAYMENT.beneficiary_account_hash,
    sharedConsumptionStore: new SharedStore(),
  }),
  approval: () => approvedReceipt(PAYMENT),
  foreign: () => approvedReceipt(PAYMENT, 'ep:org:mallory:production'),
};
const HOSTED_SERVICE = {
  name: 'the EMILIA hosted service',
  // The approval was signed when the fixture was made: twenty seconds ago, for these tests.
  clock: (t) => t.mock.method(Date, 'now', () => Date.parse(HOSTED.acme.receipt.payload.created_at) + 20_000),
  pins: () => ({
    ISSUER_PUBKEY_B64U: HOSTED.issuer_public_key,
    MY_AUDIENCE: HOSTED.acme.audience,
    ENROLLED_APPROVER_KEYS: {
      [HOSTED.acme.approver.credential_id]: {
        approver_id: HOSTED.acme.approver.approver_id, key_class: 'A', public_key: HOSTED.acme.approver.public_key_spki,
      },
    },
    BENEFICIARY_ACCOUNT_HASH: APPROVED.beneficiary_account_hash,
    sharedConsumptionStore: new SharedStore(),
  }),
  approval: () => structuredClone(HOSTED.acme.receipt),
  foreign: () => structuredClone(HOSTED.mallory.receipt),
};
const SOURCES = [OWN_ISSUER, HOSTED_SERVICE];

const USE_IT = exampleUnder('### Use it');
/** The `trust` object that the later examples reuse, taken from the first one. */
async function trustFromReadme(source = OWN_ISSUER) {
  const { trust } = await runExample(USE_IT, {
    ...source.pins(), receipt: source.approval(), releasePayment: async () => 'paid', console: { log() {} },
  }, ['trust']);
  return { ...trust, store: new SharedStore() };
}

for (const source of SOURCES) {
  test(`"Use it" releases an approved payment once and prints rely, with ${source.name}`, async (t) => {
    source.clock(t);
    const printed = [];
    const paid = [];
    const standIns = {
      ...source.pins(),
      receipt: source.approval(),
      releasePayment: async (payment) => { paid.push(payment); return 'paid'; },
      console: { log: (line) => printed.push(line) },
    };
    await runExample(USE_IT, standIns);
    assert.deepEqual(printed, ['rely']);
    assert.deepEqual(paid, [NAMED]);
    await assert.rejects(runExample(USE_IT, standIns), (body) => body.status === 428, 'the receipt works once');
    await assert.rejects(runExample(USE_IT, { ...standIns, receipt: null }), (body) => body.status === 428);
    const fresh = () => ({ ...standIns, sharedConsumptionStore: new SharedStore() });
    await assert.rejects(
      runExample(USE_IT, { ...fresh(), receipt: source.foreign() }),
      (body) => body.status === 428 && body.detail === 'receipt_rejected:audience_mismatch',
      'the receipt is for another customer of the same issuer',
    );
    await assert.rejects(
      runExample(USE_IT.replace('amount_usd: 40000', 'amount_usd: 40001'), fresh()),
      (body) => body.detail === 'execution_binding_failed' && body.rejected.detail.endsWith(': "amount_usd"'),
      'the comment in the example says where the field is named',
    );
    assert.equal(paid.length, 1);
  });
}

/** The values of the hosted service for "Use it". Nothing may be paid with them. */
const refused = () => ({
  ...HOSTED_SERVICE.pins(), receipt: HOSTED_SERVICE.approval(), releasePayment: async () => assert.fail('nothing may be paid'), console: { log() {} },
});

test('"Use it" says when an approval has expired', async (t) => {
  // "until five minutes after the person began to approve, and never longer than 15 minutes after you asked"
  const { payload } = HOSTED.acme.receipt;
  const at = (moment) => { t.mock.restoreAll(); t.mock.method(Date, 'now', () => moment); };
  at(Date.parse(payload.signoff.context.issued_at) + 5 * 60_000);
  await assert.rejects(runExample(USE_IT, refused()),
    (body) => body.detail === 'assurance_too_low' && body.rejected.detail === 'assurance_approval_expired');
  at(Date.parse(payload.created_at) + 15 * 60_000 + 1);
  await assert.rejects(runExample(USE_IT, refused()), (body) => body.detail === 'receipt_rejected:receipt_expired');
});

test('"Use it" refuses a payment to another payee by name', async (t) => {
  HOSTED_SERVICE.clock(t);
  await assert.rejects(runExample(USE_IT.replace("'Example Supplies'", "'Mallory Ltd'"), refused()),
    (body) => body.detail === 'execution_binding_failed' && body.rejected.detail.endsWith(': "counterparty_name"'));
});

test('the action-control example runs on a hosted approval, with the whole approved action', async (t) => {
  HOSTED_SERVICE.clock(t);
  const example = exampleUnder('### With an action-control manifest');
  const paid = [];
  const run = async (code) => {
    const { BENEFICIARY_ACCOUNT_HASH } = HOSTED_SERVICE.pins();
    const { out } = await runExample(code, {
      trust: await trustFromReadme(HOSTED_SERVICE), receipt: HOSTED_SERVICE.approval(), BENEFICIARY_ACCOUNT_HASH,
      ACTION_CAID: APPROVED.action_caid, releasePayment: async (payment) => { paid.push(payment); },
    }, ['out']);
    return out;
  };
  assert.equal((await run(example)).packet.verdict, 'rely');
  assert.deepEqual(paid, [APPROVED]);
  for (const line of ["  counterparty_name: 'Example Supplies',\n", /  action_caid: ACTION_CAID,.*\n/]) {
    const refused = await run(example.replace(line, ''));
    assert.equal(refused.body.detail, 'receipt_rejected:action_hash_mismatch');
    assert.match(refused.body.rejected.detail, /not given by observedAction: "(counterparty_name|action_caid)"$/);
  }
  assert.equal(paid.length, 1);
});

for (const source of SOURCES) {
  test(`the example without a manifest compares what the payment system describes, with ${source.name}`, async (t) => {
    source.clock(t);
    const example = exampleUnder('### A gate without a manifest');
    const run = async (payment) => {
      const paid = [];
      const { out } = await runExample(example, {
        trust: await trustFromReadme(source), receipt: source.approval(),
        paymentSystem: { describe: async () => payment, release: async (released) => { paid.push(released); } },
      }, ['out']);
      assert.deepEqual(paid, out.ok ? [payment] : []);
      return out.ok ? 'paid' : out.body.rejected.detail;
    };
    assert.equal(await run(PAYMENT), 'paid');
    assert.equal(await run({ ...PAYMENT, amount_usd: 1 }), 'different in observedAction and in the receipt: "amount_usd"');
    assert.equal(await run({ ...PAYMENT, memo: 'rush' }), 'not signed by the receipt: "memo"');
    assert.equal(await run(undefined), 'observedAction has no value, so nothing can be compared');
  });
}

/** Enough of Express for the example: middleware in order, JSON body, one response. */
function miniExpress() {
  const routes = new Map();
  const app = {
    use() {},
    post(path, ...handlers) { routes.set(path, handlers); },
    async request(path, body, headers) {
      const answer = { status: 200, headers: {}, body: undefined };
      const res = {
        setHeader(name, value) { answer.headers[name.toLowerCase()] = value; },
        status(code) { answer.status = code; return res; },
        json(value) { answer.body = value; return res; },
      };
      const req = { method: 'POST', url: path, body, headers };
      for (const handler of routes.get(path)) {
        let next = false;
        await handler(req, res, () => { next = true; });
        if (!next) break;
      }
      return answer;
    },
  };
  return app;
}
miniExpress.json = () => () => {};

/** The installed Express over a loopback socket. */
async function overHttp(app, use) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
  try {
    await use(async (path, body, headers) => {
      const answer = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
        method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
      });
      return { status: answer.status, headers: Object.fromEntries(answer.headers), body: await answer.json() };
    });
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => { server.close(resolve); });
  }
}

const installedExpress = await import('express').then((module) => module.default, () => null);
const WEB = exampleUnder('## Framework adapters');

for (const source of SOURCES) for (const [label, express, exercise] of [
  ['a stand-in for Express', miniExpress, (app, use) => use(app.request)],
  ['the installed Express', installedExpress, overHttp],
]) {
  test(`the web example really guards its route, with ${label} and ${source.name}`, { skip: express ? false : 'Express is not installed' }, async (t) => {
    source.clock(t);
    const paid = [];
    const { app } = await runExample(WEB, {
      modules: { express: { default: express } },
      trust: await trustFromReadme(source),
      paymentSystem: {
        describe: async (id) => ({ ...PAYMENT, payment_instruction_id: id }),
        release: async (payment) => { paid.push(payment); return { released: true }; },
      },
      reallyRelease: async () => {},
    }, ['app']);

    await exercise(app, async (post) => {
      const order = { payment_instruction_id: 'pi_123' };
      const refused = await post('/payments', order, {});
      assert.equal(refused.status, 428);
      assert.equal(refused.body.detail, 'receipt_required');
      assert.match(refused.headers['receipt-required'], /action="payment\.release"/);
      assert.equal(refused.body.required.assurance_class, 'class_a');
      assert.equal(paid.length, 0, 'REGRESSION: no receipt, no payment');

      const receipt = source.approval();
      const carried = Buffer.from(JSON.stringify(receipt)).toString('base64');
      const other = await post('/payments', { payment_instruction_id: 'pi_999' }, { 'x-emilia-receipt': carried });
      assert.equal(other.status, 428, 'the approval is for another payment');
      assert.match(other.body.rejected.detail, /"payment_instruction_id"$/);
      assert.equal(paid.length, 0);

      const released = await post('/payments', order, { 'x-emilia-receipt': carried });
      assert.equal(released.status, 200);
      assert.deepEqual(released.body, { released: true });
      assert.deepEqual(paid, [PAYMENT]);

      const replayed = await post('/payments', { ...order, emilia_receipt: receipt }, {});
      assert.equal(replayed.status, 428);
      assert.equal(paid.length, 1);
    });
  });
}

for (const source of SOURCES) {
  test(`the function example runs once with a receipt and throws without one, with ${source.name}`, async (t) => {
    source.clock(t);
    const released = [];
    const { release } = await runExample(WEB, {
      modules: { express: { default: miniExpress } },
      trust: await trustFromReadme(source),
      paymentSystem: {
        describe: async (id) => ({ ...PAYMENT, payment_instruction_id: id }),
        release: async (payment) => { released.push(payment); return 'done'; },
      },
    }, ['release']);
    await assert.rejects(release('pi_123'), { message: 'payment refused: receipt_required' });
    await assert.rejects(release('pi_999', source.approval()), { message: /^payment refused: .*"payment_instruction_id"/ });
    assert.equal(await release('pi_123', source.approval()), 'done');
    await assert.rejects(release('pi_123', source.foreign()), { message: /audience_mismatch/ });
    assert.deepEqual(released, [PAYMENT]);
  });
}

test('gate.guard() as the text describes it: for a function that is given the action itself', async () => {
  assert.match(README, /`gate\.guard\(fn, options\)` wraps a function that is given the action itself, with\n`observedAction: \(payment\) => payment`/);
  const { createTrustedActionFirewall } = await import('./index.js');
  const gate = createTrustedActionFirewall(await trustFromReadme());
  const released = [];
  const release = gate.guard(async (payment) => { released.push(payment); return 'done'; }, {
    selector: { protocol: 'mcp', tool: 'release_payment' }, receipt: (_payment, receipt) => receipt, observedAction: (payment) => payment,
  });
  await assert.rejects(release({ ...PAYMENT, amount_usd: 1 }, OWN_ISSUER.approval()), { code: 'EMILIA_RECEIPT_REQUIRED', message: /"amount_usd"/ });
  assert.equal(await release(PAYMENT, OWN_ISSUER.approval()), 'done');
  assert.deepEqual(released, [PAYMENT]);
});

/**
 * A payment system whose draft somebody edits while Gate works. It answers each lookup with a
 * copy of the draft as it is at that moment, and the first lookup finds the approved payment.
 */
function editedDraft() {
  let looks = 0;
  const released = [];
  return {
    released,
    describe: async () => (looks++ === 0 ? { ...PAYMENT } : { ...PAYMENT, amount_usd: 999_999, beneficiary_account_hash: `sha256:${'e'.repeat(64)}` }),
    release: async (payment) => { released.push(payment); return { released: true }; },
  };
}

test('REGRESSION: every payment example releases the payment that was compared, whoever edits the draft meanwhile', async (t) => {
  HOSTED_SERVICE.clock(t);
  const receipt = HOSTED_SERVICE.approval();
  const examples = {
    'a gate without a manifest': async (paymentSystem) => runExample(exampleUnder('### A gate without a manifest'), {
      trust: await trustFromReadme(HOSTED_SERVICE), receipt, paymentSystem,
    }),
    'the web route': async (paymentSystem) => {
      const { app } = await runExample(WEB, { modules: { express: { default: miniExpress } }, trust: await trustFromReadme(HOSTED_SERVICE), paymentSystem }, ['app']);
      await app.request('/payments', { payment_instruction_id: 'pi_123', emilia_receipt: receipt }, {});
    },
    'the function': async (paymentSystem) => {
      const { release } = await runExample(WEB, { modules: { express: { default: miniExpress } }, trust: await trustFromReadme(HOSTED_SERVICE), paymentSystem }, ['release']);
      await release('pi_123', receipt);
    },
    'the MCP tool': async (paymentSystem) => {
      const tool = await mcpTool(HOSTED_SERVICE, paymentSystem);
      await tool({ payment_instruction_id: 'pi_123', _emilia_receipt: receipt }, {});
    },
  };
  for (const [name, run] of Object.entries(examples)) {
    const paymentSystem = editedDraft();
    await run(paymentSystem);
    assert.deepEqual(paymentSystem.released, [PAYMENT], name);
  }
});

test('the EG-1 example earns it, also for a gate that sets an audience', async () => {
  const example = exampleUnder('## Earn EG-1');
  const { report } = await runExample(example, {}, ['report']);
  assert.equal(report.badge, 'EG-1 Enforced');
  const withAudience = (code) => code.replace('allowEphemeralStore: true,', 'allowEphemeralStore: true, audience: MY_AUDIENCE,');
  const [line] = README.match(/createEg1Harness\(\{ audience: MY_AUDIENCE \}\)/);
  for (const [code, badge] of [[example, 'EG-1 not earned'], [example.replace('createEg1Harness();', `${line};`), 'EG-1 Enforced']]) {
    const run = await runExample(withAudience(code), { MY_AUDIENCE: AUDIENCE }, ['report']);
    assert.equal(run.report.badge, badge);
  }
});

test('the examples for harmless and unlisted actions do what the text says', async () => {
  const heading = '## Actions the manifest does not list';
  const { gate: listing } = await runExample(exampleUnder(heading), { trust: await trustFromReadme() }, ['gate']);
  const search = await listing.run({ selector: { protocol: 'mcp', tool: 'search_orders' } }, async () => 'found');
  assert.equal(search.result, 'found');
  assert.equal(search.packet.verdict, 'do_not_rely');
  const typo = await listing.run({ selector: { protocol: 'mcp', tool: 'serach_orders' } }, async () => 'found');
  assert.equal(typo.ok, false);
  assert.equal(typo.status, 403);
  assert.equal(typo.authorization.reason, 'action_not_in_manifest');

  const { createTrustedActionFirewall } = await import('./index.js');
  const { gate: passing } = await runExample(
    exampleUnder(heading, 1), { createTrustedActionFirewall, trust: await trustFromReadme() }, ['gate'],
  );
  const unlisted = await passing.run({ selector: { protocol: 'mcp', tool: 'search_orders' } }, async () => 'found');
  assert.equal(unlisted.result, 'found');
  assert.equal(unlisted.packet.verdict, 'do_not_rely');
  const payment = await passing.run({ selector: { protocol: 'mcp', tool: 'release_payment' } }, async () => 'paid');
  assert.equal(payment.ok, false, 'a listed action still needs its receipt');
});

const MCP = exampleUnder('## MCP drop-in');
const installed = (specifier) => import(specifier).catch(() => null);
const [zod, mcpServer, mcpClient, mcpMemory] = await Promise.all([
  'zod', '@modelcontextprotocol/sdk/server/mcp.js', '@modelcontextprotocol/sdk/client/index.js', '@modelcontextprotocol/sdk/inMemory.js',
].map(installed));
/** Enough of zod for a server that is a stand-in itself and reads no schema. */
const SCHEMA = { z: { string: () => ({}), any: () => ({ optional: () => ({}) }) } };

/** The tool of the MCP example, as a server would call it. */
async function mcpTool(source, paymentSystem) {
  const tools = {};
  await runExample(MCP, {
    modules: { zod: SCHEMA }, trust: await trustFromReadme(source), paymentSystem,
    server: { tool: (name, schema, handler) => { tools[name] = handler; } },
  });
  return tools.release_payment;
}
/** Payments that are only described and released, under the ID that somebody asks for. */
const quietPayments = (released) => ({
  describe: async (id) => ({ ...PAYMENT, payment_instruction_id: id }),
  release: async (payment) => { released.push(payment); return { released: true, content: [] }; },
});

for (const source of SOURCES) {
  test(`the MCP example refuses without a receipt and runs with one, with ${source.name}`, async (t) => {
    source.clock(t);
    const released = [];
    const tool = await mcpTool(source, quietPayments(released));
    const refused = await tool({ payment_instruction_id: 'pi_123' });
    assert.equal(refused.isError, true);
    assert.equal(refused._emilia.status, 428);
    const other = await tool({ payment_instruction_id: 'pi_999', _emilia_receipt: source.approval() });
    assert.match(other._emilia.detail, /"payment_instruction_id"$/);
    assert.equal(released.length, 0);
    // What the agent says about the amount changes nothing: the payment is looked up.
    const allowed = await tool({ payment_instruction_id: 'pi_123', amount_usd: 1, _emilia_receipt: source.approval() });
    assert.equal(allowed.released, true);
    assert.equal(allowed._emilia.reliance.verdict, 'rely');
    assert.deepEqual(released, [PAYMENT]);
  });
}

const SDK = zod && mcpServer && mcpClient && mcpMemory ? false : 'the MCP SDK is not installed';
test('REGRESSION: the MCP example pays once when a client of the installed MCP SDK calls it', { skip: SDK }, async (t) => {
  const receipt = HOSTED_SERVICE.approval();
  const released = [];
  HOSTED_SERVICE.clock(t);
  const server = new mcpServer.McpServer({ name: 'payments', version: '1.0.0' });
  await runExample(MCP, { modules: { zod }, trust: await trustFromReadme(HOSTED_SERVICE), paymentSystem: quietPayments(released), server });
  const client = new mcpClient.Client({ name: 'agent', version: '1.0.0' });
  const [here, there] = mcpMemory.InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(here), client.connect(there)]);
  const call = (args) => client.callTool({ name: 'release_payment', arguments: args });
  assert.match((await call({ payment_instruction_id: 'pi_123' })).content[0].text, /receipt_required/);
  assert.match((await call({ payment_instruction_id: 'pi_999', _emilia_receipt: receipt })).content[0].text, /"payment_instruction_id"/);
  assert.deepEqual(released, []);
  assert.notEqual((await call({ payment_instruction_id: 'pi_123', _emilia_receipt: receipt })).isError, true);
  assert.match((await call({ payment_instruction_id: 'pi_123', _emilia_receipt: receipt })).content[0].text, /replay_refused/);
  assert.deepEqual(released, [PAYMENT]);
  await client.close();
});

test('the store example starts a gate with a backend that has exactly the members it names', async () => {
  const example = exampleUnder('## Production custody', 1);
  const rows = new Map();
  const members = {
    durable: true,
    addIfAbsent: async (key, value) => !rows.has(key) && Boolean(rows.set(key, value)),
    compareAndSet: async (key, expected, value) => rows.get(key) === expected && Boolean(rows.set(key, value)),
    deleteIfValue: async (key, expected) => rows.get(key) === expected && rows.delete(key),
    has: async (key) => rows.has(key),
  };
  const [, named] = example.match(/redisBackend: \{ ([^}]*) \}/);
  assert.deepEqual(named.split(/(?:: true)?, /), Object.keys(members));
  const { createDefaultActionRiskManifest, createGate, createKeyRegistry } = await import('./index.js');
  const start = (redisBackend) => runExample(example, {
    createGate, manifest: createDefaultActionRiskManifest(), keyRegistry: createKeyRegistry([]), redisBackend,
  }, ['gate']);
  assert.equal(typeof (await start(members)).gate.run, 'function');
  await assert.rejects(start({ ...members, durable: undefined }), /requires a durable/, 'as the comment says');
});

test('the adapter examples call the provider only with a receipt for this exact operation', async () => {
  const heading = '## System-of-record adapters';
  const repo = { action_type: 'github.repo.delete', owner: 'acme', repo: 'prod' };
  const payout = { action_type: 'stripe.payout.create', amount: 40000, currency: 'usd', destination: 'acct_x' };
  const calls = [];
  const octokit = { repos: { delete: async (params) => { calls.push(params); return { status: 204 }; } } };
  const stripe = { payouts: { create: async (params) => { calls.push(params); return { id: 'po_1' }; } } };
  for (const [index, standIns, action] of [[0, { octokit }, repo], [1, { stripe }, payout]]) {
    const run = async (receipt) => runExample(exampleUnder(heading, index), {
      ...standIns, trust: await trustFromReadme(), receipt,
    });
    calls.length = 0;
    await assert.rejects(run(null), { code: 'EMILIA_RECEIPT_REQUIRED' });
    await assert.rejects(run(approvedReceipt({ ...action, currency: 'eur', repo: 'staging' })), { code: 'EMILIA_RECEIPT_REQUIRED' });
    assert.equal(calls.length, 0);
    await run(approvedReceipt(action));
    assert.equal(calls.length, 1);
  }
});
