#!/usr/bin/env node
// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
// Checks a signed request with nothing but this folder and DNS.
//
//   node check.mjs PO-7-acme.com.txt --from acme.com --me borealis.com
//
// `--from` is the company you believe you deal with, from your own records.
// Ends with 0 only for a clear yes, 1 for a no, 2 when it could not find out.
import { readFileSync } from 'node:fs';
import { Resolver } from 'node:dns/promises';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import { normalizeDomain, readCommitment, readRecord, recordHost, signedText, WHY } from './commitment.mjs';

/** What a company shows in its own DNS. Throws when DNS gives no answer. `server` is a DNS server of your choice. */
export async function companyRecords(domain, server) {
  const resolver = new Resolver({ timeout: 3000, tries: 2 });
  if (server) resolver.setServers([server]);
  try { return (await resolver.resolveTxt(recordHost(domain))).map((pieces) => pieces.join('').trim()); } catch (error) {
    if (['ENOTFOUND', 'ENODATA'].includes(error.code)) return [];
    throw error;
  }
}

/**
 * For your own order system. Act only on `ok`, and only on what is in
 * `commitment`. The same file gets the same yes every time, so keep a list of the
 * numbers you have filled, or accept at EMILIA.
 */
export async function check(text, { from, me, server }) {
  if (!normalizeDomain(me)) throw new Error('Say who you are, as in me: borealis.com. Otherwise an order for somebody else looks good.');
  return readCommitment(signedText(text), { from, to: me, records: await companyRecords(normalizeDomain(from) ?? from, server) });
}

async function main() {
  const { values, positionals: [file] } = parseArgs({ allowPositionals: true, options: { from: { type: 'string' }, me: { type: 'string' }, dns: { type: 'string' }, record: { type: 'boolean' }, 'emilia-key': { type: 'string' } } });
  const { from, me, dns, record, 'emilia-key': emiliaKey } = values;
  if (!file || !normalizeDomain(from) || (record ? !emiliaKey || (me !== undefined && !normalizeDomain(me)) : !normalizeDomain(me))) {
    console.error('node check.mjs <file> --from <their domain> --me <your domain>\nnode check.mjs <file> --from <their domain> --record --emilia-key <key>   for a record or a proof you saved earlier');
    return 2;
  }
  const text = readFileSync(file, 'utf8');
  if (record) {
    const found = await readRecord(text, { from, to: me, emiliaKey });
    if (!found) { console.log('NO. This record proves nothing about that company, or it is for another one than yours.'); return 1; }
    console.log(`YES. ${found.commitment.from} signed this, and its key was in its own domain on ${new Date(found.keySeenAt).toISOString()}.${found.accepted ? `\nIt was accepted ${new Date(found.accepted.at).toISOString()} by someone who typed the name ${JSON.stringify(found.accepted.typedName)}. Nobody checked who that was.${found.accepted.freedAt ? `\n${found.commitment.from} freed the number ${new Date(found.accepted.freedAt).toISOString()}. Somebody else may have used its key. Ask that company.` : ''}` : ''}`);
    console.log(JSON.stringify(found.commitment, null, 2));
    return 0;
  }
  let checked;
  try { checked = await check(text, { from, me, server: dns }); } catch {
    console.log(`UNKNOWN. The key of ${from} could not be looked up. That says nothing about the request. Do not act on it yet.`);
    return 2;
  }
  if (!checked.ok) { console.log(`NO. ${WHY[checked.why]}`); return 1; }
  console.log(`YES. ${checked.commitment.says}\nThe same file gets this answer every time. Make sure that you did not already fill this number.`);
  console.log(JSON.stringify(checked.commitment, null, 2));
  return 0;
}
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exitCode = await main();
