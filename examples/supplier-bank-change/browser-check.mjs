// @ts-nocheck — runnable example, plain JavaScript.
// SPDX-License-Identifier: Apache-2.0
// Optional. Needs Chrome. Runs the page's side of an approval in a real browser
// with Chrome's virtual authenticator, then lets the buyer decide from the
// signature alone. The key is thrown away. No person or device is involved.
// Run: node examples/supplier-bank-change/browser-check.mjs
import { createServer } from 'node:http';
import { verifyRegistrationResponse } from '@simplewebauthn/server';
import { chromium } from 'playwright';
import { createApprovalService } from './approvals.mjs';
import { createBuyer } from './buyer.mjs';
import { approvalsClient, approvalsEndpoint } from './http.mjs';

const server = createServer((_request, response) => response.setHeader('content-type', 'text/html').end('<title>approval</title>'));
await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
const site = { rpId: 'localhost', origin: `http://localhost:${server.address().port}` };
const browser = await chromium.launch({ channel: 'chrome' });
try {
  const page = await browser.newPage();
  const devtools = await page.context().newCDPSession(page);
  await devtools.send('WebAuthn.enable');
  await devtools.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal',
    hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  await page.goto(site.origin);

  const enrolment = Buffer.alloc(32, 7).toString('base64url');
  const created = await page.evaluate(async ({ challenge, rp }) => {
    const c = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON({ rp: { id: rp, name: 'Approvals' },
      user: { id: 'ZGFuYQ', name: 'dana', displayName: 'Dana' }, challenge, pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { userVerification: 'required' } }) });
    return c.toJSON();
  }, { challenge: enrolment, rp: site.rpId });
  const { registrationInfo } = await verifyRegistrationResponse({ response: created, expectedChallenge: enrolment, expectedOrigin: site.origin, expectedRPID: site.rpId });
  const credential = () => ({ ...registrationInfo.credential, userHandle: 'ZGFuYQ' });

  const approvals = createApprovalService({ ...site, people: new Map([['dana', credential()]]) });
  const answer = approvalsEndpoint(approvals, async () => ({ id: 'acme', name: 'Acme' }));
  const wire = approvalsClient({ url: `${site.origin}/approvals`, authorization: 'Bearer test', fetch: (url, init) => answer(new Request(url, init)) });
  const suppliers = new Map([['sup-42', { name: 'Northwind Parts', account: 'acct-0017', agents: {}, approver: { person: 'dana', credential: credential() } }]]);
  const buyer = createBuyer({ approvals: wire, approvalSite: site, suppliers,
    mayAct: async () => 'may_act', records: { write: async () => ({ written: true }), find: async () => true } });

  const results = {};
  for (const decision of ['refused', 'approved']) {
    const made = await buyer.request({ supplier: 'sup-42', new_account: 'acct-0018' });
    const at = { approval: made.approval, person: 'dana' };
    const response = await page.evaluate(async (options) => (await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })).toJSON(), approvals.page.choose({ ...at, decision }));
    await approvals.page.answer({ ...at, response });
    const { status } = await buyer.collect(made.operation);
    results[decision] = [status, (await buyer.apply(made.operation, { supplier: 'sup-42', new_account: 'acct-0018' })).status];
  }
  console.log(JSON.stringify({ browser: `Chrome ${browser.version()}`, ...results }));
  if (JSON.stringify(results) !== JSON.stringify({ refused: ['refused', 'declined'], approved: ['approved', 'changed'] })) process.exitCode = 1;
} finally { await browser.close(); server.close(); }
