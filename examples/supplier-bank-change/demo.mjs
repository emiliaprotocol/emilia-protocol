// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
// node --import ./scripts/ts-loader/register.mjs examples/supplier-bank-change/demo.mjs
import { MONDAY, SHUT_OFF, createWorld } from './fixture.mjs';

const say = (text = '') => console.log(text);
const WORDS = { changed: 'CHANGED', declined: 'REFUSED', held: 'ON HOLD' };

async function run(title, monday = () => {}, options = {}) {
  const world = createWorld();
  const made = await world.friday(options);
  world.clock.at = MONDAY;
  await monday(world);
  const { status, reason } = await world.change(made);
  const signature = await world.buyer.collect(made.operation);
  say(title);
  say(`  Dana's signed approval on file:  ${signature.status}`);
  say(`  Bank account change:             ${WORDS[status]}${reason ? ` (${reason.replaceAll('_', ' ')})` : ''}`);
  say(`  Acme now pays:                   ${world.suppliers.get('sup-42').account}`);
  say();
}

say('Friday: Northwind asks Acme to pay a new bank account. Dana, Northwind\'s controller, signs with a passkey.');
say('Monday: Acme is about to make the change. What happened to Dana over the weekend?');
say();
await run('1. Nothing. Dana still works there.');
await run('2. Dana was dismissed. Northwind uses Okta.', (w) => w.receiveAccountMessage(SHUT_OFF.okta));
await run('3. Dana was dismissed. Northwind uses Microsoft Entra.', (w) => w.receiveAccountMessage(SHUT_OFF.entra));
await run('4. Dana\'s account was only suspended, so no message was sent. Acme asks live.', (w) => { w.directory.suspended = true; });
await run('5. Dana\'s AI agent asked for the change, and Dana was dismissed.', (w) => w.receiveAccountMessage(SHUT_OFF.okta), { agent: 'agent-7' });
await run('6. Nobody can reach the authority service.', (w) => { w.service.online = false; });
