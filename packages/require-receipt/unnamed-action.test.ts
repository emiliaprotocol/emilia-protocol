// SPDX-License-Identifier: Apache-2.0
// `action` may be a function that looks up what a request does. When it finds
// nothing, there is nothing to compare the receipt with, and a receipt for any
// other action once opened the call.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalizeStrictJson, makeReceiptGate, requireEmiliaReceipt } from './index.js';

const issuer = crypto.generateKeyPairSync('ed25519');
const ISSUER = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');

function receipt(action: string): any {
  const payload = {
    receipt_id: `rcpt_${crypto.randomUUID()}`, subject: 'agent:example', created_at: new Date().toISOString(),
    claim: { action_type: action, outcome: 'allow' },
  };
  const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
  return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}

/** The route's own table: it knows how to name a refund and nothing else. */
const ACTIONS: Record<string, any> = { refund: 'refund.issue', blank: ' ', number: 7 };

test('REGRESSION: makeReceiptGate refuses a call whose action function finds no name', async () => {
  const gate = makeReceiptGate({ action: (target: string) => ACTIONS[target], trustedKeys: [ISSUER] });
  for (const target of ['delete-account', 'blank', 'number', undefined]) {
    let effects = 0;
    const out: any = await gate.run(receipt('refund.issue'), { target }, async () => { effects += 1; });
    assert.equal(out.ok, false);
    assert.equal(out.body.rejected.reason, 'action_not_named');
    assert.equal(effects, 0);
  }
  const refunded: any = await gate.run(receipt('refund.issue'), { target: 'refund' }, async () => 'refunded');
  assert.equal(refunded.result, 'refunded');
  const other: any = await gate.run(receipt('payment.release'), { target: 'refund' }, async () => 'refunded');
  assert.equal(other.body.rejected.reason, 'action_mismatch');
});

test('REGRESSION: requireEmiliaReceipt refuses a request whose action function finds no name', () => {
  const middleware = requireEmiliaReceipt({ action: (req: any) => ACTIONS[req.path], trustedKeys: [ISSUER] });
  const request = (path: string) => {
    const seen: any = { ran: false };
    const res = {
      setHeader() {},
      status(code: number) { seen.status = code; return res; },
      json(body: any) { seen.body = body; return res; },
    };
    middleware({ path, headers: {}, body: { emilia_receipt: receipt('refund.issue') } }, res, () => { seen.ran = true; });
    return seen;
  };
  for (const path of ['delete-account', 'blank', 'number']) {
    const seen = request(path);
    assert.equal(seen.ran, false);
    assert.equal(seen.status, 402);
    assert.equal(seen.body.rejected.reason, 'action_not_named');
  }
  assert.equal(request('refund').ran, true);
});
