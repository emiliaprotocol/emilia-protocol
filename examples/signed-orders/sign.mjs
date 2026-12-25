#!/usr/bin/env node
// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
// The signer on the command line, for people. An agent or a purchasing system
// calls createSigner in signer.mjs instead.
//
//   node sign.mjs key acme.com --for people --max 5000USD   makes a key file and shows the DNS line
//   node sign.mjs request order.json --by dana@acme.com     signs one request by the rules in rules.json
//
// The passphrase is asked for, or taken from EMILIA_KEY_PASSPHRASE. Whoever has it
// can type any name after --by. This command does not check who you are.
import { readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { keyRecord, newCompanyKey, normalizeDomain, openKey, sealKey, typedMoney } from './commitment.mjs';
import { createSigner, Refused } from './signer.mjs';

const keyFile = (company, use) => `${company}-key-${use}.json`;
const passphrase = () => process.env.EMILIA_KEY_PASSPHRASE ?? new Promise((resolve) => {
  const ask = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  ask.question('Passphrase: ', (typed) => { ask.close(); console.log(); resolve(typed); });
  ask._writeToOutput = () => {}; // Do not show what is typed.
});

async function makeKey(given, { for: use = 'people', max }) {
  const company = normalizeDomain(given);
  const [, amount = '', currency = ''] = /^([0-9.,]+)([A-Z]{3})$/.exec(max ?? '') ?? [];
  const limit = typedMoney(amount, currency);
  if (!company || !['people', 'agents'].includes(use) || (max !== undefined && !limit)) throw new Refused('node sign.mjs key <your domain> [--for people|agents] [--max 5000USD]');
  const { key, secret } = await newCompanyKey();
  writeFileSync(keyFile(company, use), await sealKey({ company, key, secret }, await passphrase()), { flag: 'wx', mode: 0o600 });
  const { type, host, value } = keyRecord(company, { key, by: use, max: limit });
  console.log(`Saved ${keyFile(company, use)}. Whoever has it and its passphrase can sign in the name of ${company}.\n\nAdd this to your DNS:\n  ${type}  ${host}\n  ${value}`);
}

async function signRequest(file, by) {
  // { "company", "may", "used" }: see createSigner. A list of who has left stands in for your directory here.
  const { company, may, used, left = [] } = JSON.parse(readFileSync('rules.json', 'utf8'));
  const request = JSON.parse(readFileSync(file, 'utf8'));
  // A file is only what somebody wrote. Who asks is said by whoever types this, and an approval has to come from your own system.
  for (const name of ['by', 'approvedBy']) if (Object.hasOwn(request, name)) throw new Refused(`Take "${name}" out of ${file}. ${name === 'by' ? 'Say who asks with --by.' : 'Nobody can check here that it was approved. Call createSigner from the system where people approve.'}`);
  const use = may[by]?.agentOf ? 'agents' : 'people';
  const opened = await openKey(readFileSync(keyFile(company, use), 'utf8'), await passphrase());
  if (opened.company !== company) throw new Refused(`This key belongs to ${opened.company}.`);
  const commit = createSigner({ company, may, used, keys: { [use]: { key: opened.key, secret: opened.secret } }, stillHere: async (who) => !left.includes(who) });
  const out = `${request.job.replace(/[^A-Za-z0-9.-]/g, '-')}-${company}.txt`;
  writeFileSync(out, `${await commit({ by, ...request })}\n`);
  console.log(`Signed. Send ${out} to ${request.to}.`);
}

const { values, positionals: [what, given, ...extra] } = parseArgs({ allowPositionals: true, options: { for: { type: 'string' }, max: { type: 'string' }, by: { type: 'string' } } });
try {
  if (extra.length > 0) throw new Refused(`I do not understand "${extra[0]}". Nothing was made.`);
  const stray = Object.keys(values).find((name) => !(what === 'key' ? ['for', 'max'] : ['by']).includes(name));
  if (stray) throw new Refused(`--${stray} does not go with "${what}". Nothing was made.`);
  if (what === 'key') await makeKey(given, values);
  else if (what === 'request' && given && values.by) await signRequest(given, values.by);
  else throw new Refused('node sign.mjs key <your domain> [--for people|agents] [--max 5000USD]\nnode sign.mjs request <file> --by <who asks>');
} catch (error) { console.error(error.message); process.exitCode = 1; }
