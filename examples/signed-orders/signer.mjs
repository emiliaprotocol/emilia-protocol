// SPDX-License-Identifier: Apache-2.0
// The company's own side. It runs on the company's own computers, next to its
// purchasing system, and holds the company's key. It decides by the company's own
// rules whether a request may go out in the company's name, and signs it. It asks
// nobody outside, so it works whether or not EMILIA does.
import { createHash, randomUUID } from 'node:crypto';
import { link, mkdir, open, readFile, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { amounts, signCommitment, within } from './commitment.mjs';

const sha256 = (value) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
export class Refused extends Error {}
/** After a power cut the new name in the folder has to be there too. Windows does this by itself. */
async function keepName(folder) {
  if (process.platform === 'win32') return;
  const handle = await open(folder, 'r');
  try { await handle.sync(); } finally { await handle.close(); }
}

/**
 * `may` says who can commit the company, to what and up to how much:
 *
 *   'dana@acme.com': { name: 'Dana Reyes', actions: ['order.place'], max: { amount: '5000', currency: 'USD' }, approves: { amount: '50000', currency: 'USD' } },
 *   'buying-agent':  { name: 'Buying agent', agentOf: 'dana@acme.com', actions: ['order.place'], max: { amount: '1000', currency: 'USD' } },
 *
 * `max` is what they can order alone, `approves` what they can approve for
 * somebody else. Without a limit the answer is no. `keys` holds the key for
 * requests by `people` and the one for `agents`. `used` is a folder that keeps
 * every number that was signed. Two signers with two folders do not know of each
 * other, so keep one. `stillHere` asks the company's own directory
 * whether a person still works there.
 *
 * Whoever calls this has already checked who is asking and who approved.
 */
export function createSigner({ company, keys, may, used, stillHere, now = Date.now }) {
  const known = (who) => (typeof who === 'string' && Object.hasOwn(may, who) ? may[who] : null);

  return async function commit({ by, approvedBy, to, action, job, of, fields, details, total, holdDays = 7, ...unknown }) {
    // It may be a condition, or a limit with a typing mistake. Never sign as if it were not there.
    if (Object.keys(unknown).length > 0) throw new Refused(`I do not know what "${Object.keys(unknown)[0]}" means, so nothing was signed.`);
    const asker = known(by);
    const personId = asker?.agentOf ?? by;
    const person = known(personId);
    if (!asker || !person || person.agentOf) throw new Refused(`${by} may not act for ${company}.`);
    if (![asker, person].every(({ actions }) => actions.includes(action))) throw new Refused(`${asker.name} may not do this for ${company}.`);
    // Every amount in it counts, whatever it is called. A request that spends nothing needs no limit, only the right to make it.
    const inside = (limit) => !total || [total, ...amounts(details ?? {})].every((amount) => limit && within(amount, limit));
    let approver = null;
    if (approvedBy !== undefined || ![asker, person].every(({ max }) => inside(max))) {
      approver = known(approvedBy);
      if (!approver || approver.agentOf || approvedBy === by || !inside(approver.approves)) throw new Refused(`Somebody else who can approve this amount has to approve it first.`);
    }
    for (const who of new Set([personId, ...(approver ? [approvedBy] : [])])) {
      if (!(await stillHere(who))) throw new Refused(`${who} no longer works at ${company}.`);
    }
    const key = keys[asker.agentOf ? 'agents' : 'people'];
    if (!key) throw new Refused(`${company} has no key for this.`);

    // One number is signed once. An accepted quote and an order buy the same thing, so they share their numbers.
    const request = sha256([by, approvedBy ?? null, to, action, job, of ?? null, fields, details, total ?? null, holdDays]);
    const place = join(used, `${sha256([action === 'quote.accept' ? 'order.place' : action, String(job).toUpperCase()])}.json`);
    const before = async () => { try { return JSON.parse(await readFile(place, 'utf8')); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
    const again = (kept) => {
      if (kept.request !== request) throw new Refused(`Number ${job} was already used. Use a new number.`);
      return kept.commitment; // The same request again, after a lost answer.
    };
    const kept = await before();
    if (kept) return again(kept);
    const commitment = await signCommitment({
      ...key, from: company, to, action, job, of, fields, details, total, holdDays, now,
      by: asker.agentOf ? { person: person.name, agent: asker.name } : { person: person.name }, approvedBy: approver?.name,
    });
    // Written in full and saved first, then given its name in one step. So a crash leaves the number free or used, never half.
    await mkdir(used, { recursive: true });
    const draft = `${place}.${randomUUID()}`;
    const file = await open(draft, 'wx', 0o600);
    try { await file.writeFile(JSON.stringify({ job, to, request, commitment })); await file.sync(); } finally { await file.close(); }
    try { await link(draft, place); await keepName(used); } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      return again(await before());
    } finally { await unlink(draft); }
    return commitment;
  };
}
