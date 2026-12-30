// SPDX-License-Identifier: Apache-2.0
//
// test-approver.mjs — the approver and the approver's browser, for test-install.sh.
//
// Does over HTTP what a person does on the pages /approvers/enroll and
// /signoff/<id>, with one software passkey for as long as it runs. A browser binds a
// passkey to the address it shows, so this takes that address from its caller and,
// like a browser, refuses a passkey for another domain.
//
// Usage:  node test-approver.mjs <where the app answers> <the address browsers show>
// Reads one command a line and answers each with one line of JSON:
//   enroll <administrator's key> <approver>
//   approve <signoff id> <approver> <word that the page has to show>

import readline from 'node:readline';
import { setTimeout as pause } from 'node:timers/promises';

import { createSoftAuthenticator } from '../../tests/helpers/soft-webauthn-authenticator.ts';

const [app, origin] = process.argv.slice(2);
const passkey = createSoftAuthenticator();

async function post(path, body, key) {
  const response = await fetch(app + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin, ...(key && { authorization: `Bearer ${key}` }) },
    body: JSON.stringify(body),
  });
  const answer = await response.json();
  if (!response.ok) throw new Error(`${path} answered ${response.status}: ${answer.detail}`);
  return answer;
}

/** What the passkey signs with, if a browser that shows `origin` lets it. */
function ceremony(challenge, rpId) {
  if (!`.${new URL(origin).hostname}`.endsWith(`.${rpId}`)) {
    throw new Error(`a browser at ${origin} refuses a passkey for ${rpId}`);
  }
  return { challenge, rpId, origin };
}

const commands = {
  async enroll(key, approver) {
    const { options } = await post('/api/v1/approvers/webauthn/register-options', { approver_id: approver }, key);
    const attestation = passkey.register(ceremony(options.challenge, options.rp.id));
    return post('/api/v1/approvers/webauthn/register-verify', { approver_id: approver, attestation }, key);
  },

  async approve(signoffId, approver, expected) {
    const page = await (await fetch(`${app}/signoff/${signoffId}`)).text();
    if (!page.includes(expected)) throw new Error(`the page does not show ${expected}`);
    const phrase = page.match(/AUTHORIZE [A-Z0-9 ]+/)?.[0];
    // The service wants at least three seconds between opening the page and signing.
    await pause(3_500);
    const { options } = await post(`/api/v1/signoffs/${signoffId}/webauthn-options`, {
      approver_id: approver, decision: 'approved', confirmation_phrase: phrase,
    });
    const assertion = passkey.assert(ceremony(options.challenge, options.rpId));
    return post(`/api/v1/signoffs/${signoffId}/approve-webauthn`, { approver_id: approver, decision: 'approved', assertion });
  },
};

for await (const line of readline.createInterface({ input: process.stdin })) {
  const [command, ...details] = line.split(' ');
  try {
    console.log(JSON.stringify(await commands[command](...details)));
  } catch (error) {
    console.log(JSON.stringify({ error: error.message }));
  }
}
