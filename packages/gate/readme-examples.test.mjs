// SPDX-License-Identifier: Apache-2.0
// Runs the README's examples as they are written. The first web example once
// showed a route that no manifest entry named, and Gate let every payment
// through. What an example does is part of what we publish, so it is tested.
//
// Only two things are replaced: package names resolve to this checkout, and the
// services an example names (a store, a payment system, a client) are stand-ins.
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
const RP_ID = 'approvals.example.com';
const ORIGIN = `https://${RP_ID}`;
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
const pins = () => ({
  ISSUER_PUBKEY_B64U: spki(issuer.publicKey),
  MY_AUDIENCE: AUDIENCE,
  ENROLLED_APPROVER_KEYS: {
    'cfo-passkey': { approver_id: APPROVER, key_class: 'A', public_key: spki(passkey.publicKey) },
  },
  sharedConsumptionStore: new SharedStore(),
});
const PAYMENT = {
  action_type: 'payment.release', amount_usd: 40000, currency: 'USD',
  payment_instruction_id: 'pi_123', beneficiary_account_hash: 'sha256:...',
};

const USE_IT = exampleUnder('### Use it');
/** The `trust` object that the later examples reuse, taken from the first one. */
async function trustFromReadme() {
  const { trust } = await runExample(USE_IT, {
    ...pins(), receipt: approvedReceipt(PAYMENT), releasePayment: async () => 'paid', console: { log() {} },
  }, ['trust']);
  return { ...trust, store: new SharedStore() };
}

test('"Use it" releases an approved payment once and prints rely', async () => {
  const printed = [];
  const paid = [];
  const standIns = {
    ...pins(),
    receipt: approvedReceipt(PAYMENT),
    releasePayment: async (payment) => { paid.push(payment); return 'paid'; },
    console: { log: (line) => printed.push(line) },
  };
  await runExample(USE_IT, standIns);
  assert.deepEqual(printed, ['rely']);
  assert.deepEqual(paid, [PAYMENT]);
  await assert.rejects(runExample(USE_IT, standIns), (body) => body.status === 428, 'the receipt works once');
  await assert.rejects(runExample(USE_IT, { ...standIns, receipt: null }), (body) => body.status === 428);
  await assert.rejects(
    runExample(USE_IT, { ...standIns, receipt: approvedReceipt(PAYMENT, 'ep:org:mallory:production') }),
    (body) => body.status === 428 && body.detail === 'receipt_rejected:audience_mismatch',
    'the receipt is for another customer of the same issuer',
  );
  assert.equal(paid.length, 1);
});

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

for (const [label, express, exercise] of [
  ['a stand-in for Express', miniExpress, (app, use) => use(app.request)],
  ['the installed Express', installedExpress, overHttp],
]) {
  test(`the web example really guards its route, with ${label}`, { skip: express ? false : 'Express is not installed' }, async () => {
    const paid = [];
    const { app } = await runExample(WEB, {
      modules: { express: { default: express } },
      trust: await trustFromReadme(),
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

      const receipt = approvedReceipt(PAYMENT);
      const other = await post('/payments', { payment_instruction_id: 'pi_999' }, {
        'x-emilia-receipt': Buffer.from(JSON.stringify(receipt)).toString('base64'),
      });
      assert.equal(other.status, 428, 'the approval is for another payment');
      assert.equal(paid.length, 0);

      const released = await post('/payments', order, {
        'x-emilia-receipt': Buffer.from(JSON.stringify(receipt)).toString('base64'),
      });
      assert.equal(released.status, 200);
      assert.deepEqual(released.body, { released: true });
      assert.deepEqual(paid, [PAYMENT]);

      const replayed = await post('/payments', { ...order, emilia_receipt: receipt }, {});
      assert.equal(replayed.status, 428);
      assert.equal(paid.length, 1);
    });
  });
}

test('the function example runs once with a receipt and throws without one', async () => {
  const released = [];
  const { release } = await runExample(WEB, {
    modules: { express: { default: miniExpress } },
    trust: await trustFromReadme(),
    paymentSystem: {},
    reallyRelease: async (amount) => { released.push(amount); return 'done'; },
  }, ['release']);
  await assert.rejects(release(40000), { code: 'EMILIA_RECEIPT_REQUIRED', message: /receipt_required/ });
  assert.equal(await release(40000, approvedReceipt(PAYMENT)), 'done');
  await assert.rejects(release(50000, approvedReceipt(PAYMENT)), { code: 'EMILIA_RECEIPT_REQUIRED' });
  assert.deepEqual(released, [40000]);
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

test('the MCP example refuses without a receipt and runs with one', async () => {
  const tools = {};
  const released = [];
  await runExample(exampleUnder('## MCP drop-in'), {
    trust: await trustFromReadme(),
    server: { tool: (name, handler) => { tools[name] = handler; } },
    paymentSystem: {
      describe: ({ payment_instruction_id }) => ({ ...PAYMENT, payment_instruction_id }),
      release: async (args) => { released.push(args.payment_instruction_id); return { released: true }; },
    },
  });
  const refused = await tools.release_payment({ payment_instruction_id: 'pi_123' });
  assert.equal(refused.isError, true);
  assert.equal(refused._emilia.status, 428);
  assert.equal(released.length, 0);
  const allowed = await tools.release_payment({
    payment_instruction_id: 'pi_123', _emilia_receipt: approvedReceipt(PAYMENT),
  });
  assert.equal(allowed.released, true);
  assert.equal(allowed._emilia.reliance.verdict, 'rely');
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
