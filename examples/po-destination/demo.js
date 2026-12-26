// SPDX-License-Identifier: Apache-2.0
// Generated from demo.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
import { entryPrint, signEntry, signTakeBack } from '../../lib/clearing/entry.js';
import { checkDestination } from '../../lib/clearing/check-destination.js';
import { answerFor, at, context, now, order, signer } from './fixture.js';
async function demo() {
    const signed = await signEntry(signer, order, { days: 1, now: at });
    const answer = answerFor(signed);
    const print = await entryPrint(context.buyer, order);
    const withdrawn = await signTakeBack(signer, 'order', print, () => at() + 1000);
    const received = { ...order, destination: { ...order.destination, street: '90 College Road' } };
    const results = {
        original: await checkDestination(context, answer, order, now),
        oneCentMore: await checkDestination(context, answer, { ...order, total: { ...order.total, amount: '18400.01' } }, now),
        withdrawn: await checkDestination(context, { ...answer, take_backs: [withdrawn] }, order, now),
        sameZipDifferentStreet: await checkDestination(context, answer, received, now),
    };
    console.log(JSON.stringify({ context, checkedAt: new Date(now()).toISOString(), order, print, signed, withdrawn, results }, null, 2));
}
void demo();
