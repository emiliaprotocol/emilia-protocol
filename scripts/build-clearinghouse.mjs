#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Makes public/emilia-clearinghouse.mjs from lib/clearing/tool.ts and
// public/emilia-pay-check.mjs from lib/clearing/pay.ts, each one file with no
// dependencies, and the test vectors that somebody else's checker can
// be held against. Run with --check to see whether both are up to date.
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = new URL('../', import.meta.url);
const file = (path) => new URL(path, root);
async function bundle(contents) {
  const { outputFiles } = await build({
    stdin: { contents, resolveDir: fileURLToPath(root), loader: 'ts' }, bundle: true, write: false, format: 'esm', platform: 'node', target: 'node20', charset: 'utf8', legalComments: 'none',
    absWorkingDir: fileURLToPath(root),
    plugins: [{ name: 'ts-behind-js', setup: ({ onResolve }) => onResolve({ filter: /^\..*\.js$/ }, ({ path, resolveDir }) => ({ path: fileURLToPath(new URL(path.replace(/\.js$/, '.ts'), `file://${encodeURI(resolveDir)}/`)) })) }],
  });
  return outputFiles[0].text;
}

const tool = `#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// The EMILIA Clearinghouse on the command line. Node 20 or newer, nothing to install.
// Made from lib/clearing/tool.ts by scripts/build-clearinghouse.mjs. Do not edit.
/* eslint-disable */
${await bundle("import './lib/clearing/tool.ts';")}`;

const pay = `// SPDX-License-Identifier: Apache-2.0
// Before you pay a supplier: is this really its bank account? Node 20 or newer, nothing to install.
//   import { checkPayee } from './emilia-pay-check.mjs';
// Made from lib/clearing/pay.ts by scripts/build-clearinghouse.mjs. Do not edit.
/* eslint-disable */
${await bundle("export { checkPayee, checkAirwallex, fromAirwallex } from './lib/clearing/pay.ts';")}`;

// --- Test vectors -----------------------------------------------------------

const library = await bundle("export * from './lib/clearing/entry.ts'; export { decide, printsFor } from './lib/clearing/verdict.ts'; export { keyRecord } from './lib/exchange/commitment.ts';");
const { ACCOUNT_ROUNDS, accountFacts, decide, entryPrint, keyRecord, orderFacts, signEntry, signTakeBack } = await import(`data:text/javascript,${encodeURIComponent(library)}`);

/** A test key, made from a fixed and public seed. Anyone can sign with it. Never put it in a web domain. */
function testKey(byte) {
  const seed = Buffer.alloc(32, byte);
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  return { key: createPublicKey(privateKey).export({ format: 'jwk' }).x, secret: seed.toString('base64url') };
}

async function vectors() {
  const company = 'northwind.example';
  const mine = testKey(7), agents = testKey(9);
  const at = Date.UTC(2027, 0, 10, 9, 0, 0);
  const later = at + 86_400_000;
  const usd = (amount) => ({ amount, currency: 'USD' });
  const lines = [keyRecord(company, { key: mine.key }).value, keyRecord(company, { key: agents.key, by: 'agents', max: usd('5000') }).value];
  const order = orderFacts('PO-001042', usd('18400.00'), '02138-1234');
  const noPlace = orderFacts('1043', usd('250.50'));
  const account = accountFacts('GB82 WEST 1234 5698 7654 32');
  const domestic = accountFacts('000123456789', '021000021');
  const signer = { company, ...mine };
  const entry = await signEntry(signer, order, { days: 90, now: () => at });
  const open = await signEntry(signer, noPlace, { days: 90, now: () => at });
  const paid = await signEntry(signer, account, { days: 365, now: () => at });
  const byAgent = orderFacts('A-7', usd('900'), '02138');
  const agentEntry = await signEntry({ company, ...agents }, byAgent, { days: 30, agent: 'Buying agent', now: () => at });
  const over = orderFacts('A-8', usd('5000.01'), '02138');
  const overEntry = await signEntry({ company, ...agents }, over, { days: 30, agent: 'Buying agent', now: () => at });
  const takeBack = await signTakeBack(signer, 'order', await entryPrint(company, order), () => later);

  /** @param {string} signed @param {number} at */
  const part = (signed, at) => JSON.parse(Buffer.from(signed.split('.')[at], 'base64url').toString());
  const print = async (written, facts) => ({
    written, facts,
    ...(facts.kind === 'order'
      ? { method: 'SHA-256', text: JSON.stringify(['emilia-entry-v1', company, 'order', facts.number, facts.total.amount, facts.total.currency, facts.postcode]) }
      : { method: 'PBKDF2-SHA-256', rounds: ACCOUNT_ROUNDS, salt: JSON.stringify(['emilia-entry-v1', company, 'account']), text: JSON.stringify([facts.account, facts.bank]) }),
    fingerprint: await entryPrint(company, facts),
  });
  const without = { ...order, postcode: null };
  const endedPlain = await signTakeBack(signer, 'order', await entryPrint(company, without), () => later);
  const signedPlain = await signEntry(signer, without, { days: 90, now: () => at });
  const agentAfter = await signEntry({ company, ...agents }, byAgent, { days: 30, agent: 'Buying agent', now: () => later + 60_000 });
  const agentEnded = await signTakeBack(signer, 'order', await entryPrint(company, byAgent), () => later);
  const personAfter = await signEntry(signer, byAgent, { days: 30, now: () => later + 60_000 });
  /** @type {any[]} */
  const cases = [];
  /** @param {string} name @param {any} facts @param {any[]} entries @param {any} [options] */
  const add = async (name, facts, entries, { now = later, keys = lines, rule = null, has = { order: true, account: false }, take_backs = [] } = {}) => {
    const held = entries.map((entry) => ({ taken_back: null, put_in: new Date(at).toISOString(), key_since: new Date(at).toISOString(), ...entry }));
    const verdict = await decide({ company, keys, rule, since: '2027-01-01T00:00:00Z', has, address_since: null, address_name: null, looks_like: [], entries: held, take_backs }, facts, () => now);
    cases.push({ name, facts, entries: held, take_backs, keys, rule, has, now: new Date(now).toISOString(), verdict: verdict.says, ...(verdict.says === 'clears' ? { address_open: verdict.addressOpen } : {}), ...(verdict.says === 'does_not_clear' ? { firm: verdict.firm } : {}), ...(verdict.says === 'taken_back' ? { replaced: verdict.replaced } : {}) });
  };
  const held = (signed, taken_back = null) => [{ signed, taken_back }];
  const both = { has: { order: true, account: true } };
  await add('The order as signed', order, held(entry));
  await add('A total one cent off', orderFacts('1042', usd('18400.01'), '02138'), held(entry));
  await add('Another ZIP', orderFacts('1042', usd('18400'), '10001'), held(entry));
  await add('Signed without a place, checked with a ZIP', orderFacts('1043', usd('250.5'), '02138'), held(open));
  await add('Taken back', order, held(entry, takeBack), { take_backs: [takeBack] });
  await add('A take-back of the form without the ZIP ends the form with it', order, held(entry), { take_backs: [endedPlain] });
  await add('A take-back of the form with the ZIP ends the form without it', order, held(signedPlain), { take_backs: [takeBack] });
  await add('After the signature has run out', order, held(entry), { now: at + 91 * 86_400_000 });
  await add('The key line is gone from the web domain', order, held(entry), { keys: [lines[1]] });
  await add('The web domain shows no key', order, [], { keys: [] });
  await add('Nothing signed, and the company answers for nothing else', order, [], { rule: 'all' });
  await add('Joined, and nothing of this kind put in', order, [], { has: { order: false, account: false } });
  await add('An order from an AI agent within the limit', byAgent, held(agentEntry));
  await add('An order from an AI agent over the limit', over, held(overEntry));
  await add('An AI agent cannot undo a take-back', byAgent, held(agentAfter), { now: later + 120_000, take_backs: [agentEnded] });
  const gone = await signTakeBack({ company, ...testKey(11) }, 'order', await entryPrint(company, order), () => later);
  await add('The key that signed the take-back is gone', order, held(entry), { take_backs: [gone] });
  const elsewhere = { ...order, postcode: '60607' };
  const signedElsewhere = await signEntry(signer, elsewhere, { days: 90, now: () => at });
  const agentPlaced = await signEntry({ company, ...agents }, byAgent, { days: 30, agent: 'Buying agent', now: () => at });
  const replaced = await signTakeBack(signer, 'order', await entryPrint(company, order), () => later, true);
  const replacedPlain = await signTakeBack(signer, 'order', await entryPrint(company, without), () => later, true);
  const agentReplacedPlain = await signTakeBack(signer, 'order', await entryPrint(company, { ...byAgent, postcode: null }), () => later, true);
  const newer = await signEntry(signer, orderFacts('1042', usd('19000'), '02138'), { days: 90, now: () => later + 1000 });
  await add('Another version took its place', order, held(entry, replaced), { now: later + 60_000, take_backs: [replaced] });
  await add('The version that took its place', orderFacts('1042', usd('19000'), '02138'), held(newer), { now: later + 60_000 });
  await add('Replacing the form without a ZIP does not end the form with it', elsewhere, held(signedElsewhere), { take_backs: [replacedPlain] });
  await add('Nor what an AI agent placed with a ZIP', byAgent, held(agentPlaced), { take_backs: [agentReplacedPlain] });
  await add('Replacing the form with a ZIP does not end the form without it', order, held(signedPlain), { take_backs: [replaced] });
  await add('Replaced, then canceled', order, held(entry), { now: later + 120_000, take_backs: [await signTakeBack(signer, 'order', await entryPrint(company, order), () => later + 60_000), replaced] });
  await add('A person can put an order in again after a take-back', byAgent, held(personAfter), { now: later + 120_000, take_backs: [agentEnded] });
  await add('A bank account as signed', account, held(paid), both);
  await add('Another bank account', domestic, held(paid), both);

  return `${JSON.stringify({
    note: 'TEST ONLY. The keys below are made from a fixed, public seed. Never put them in a web domain.',
    company,
    keys: {
      people: { public: mine.key, test_private_seed: mine.secret, dns_name: `_emilia.${company}`, dns_value: lines[0] },
      agents: { public: agents.key, test_private_seed: agents.secret, dns_name: `_emilia.${company}`, dns_value: lines[1] },
    },
    fingerprints: [
      await print({ number: 'PO-001042', total: '18400.00', currency: 'USD', postcode: '02138-1234' }, order),
      await print({ number: '1043', total: '250.50', currency: 'USD', postcode: '' }, noPlace),
      await print({ account: 'GB82 WEST 1234 5698 7654 32', bank: '' }, account),
      await print({ account: '000123456789', bank: '021000021' }, domestic),
    ],
    entry: { signed: entry, header: part(entry, 0), payload: part(entry, 1) },
    take_back: { signed: takeBack, header: part(takeBack, 0), payload: part(takeBack, 1) },
    cases,
  }, null, 2)}\n`;
}

const made = { 'public/emilia-clearinghouse.mjs': tool, 'public/emilia-pay-check.mjs': pay, 'tests/fixtures/clearing-vectors.json': await vectors() };
let stale = false;
for (const [path, text] of Object.entries(made)) {
  if (!process.argv.includes('--check')) writeFileSync(file(path), text);
  else if (readFileSync(file(path), 'utf8') !== text) { stale = true; console.error(`${path} is out of date. Run: node scripts/build-clearinghouse.mjs`); }
}
process.exit(stale ? 1 : 0);
