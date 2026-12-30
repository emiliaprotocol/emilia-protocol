// SPDX-License-Identifier: Apache-2.0
// Write the receipt that examples/executor_approval_gate.py, its red-team suite
// and the approval notebook verify. The operator's own signer signs it, so the
// Python example runs against the shape production serves.
// tests/trust-receipt-spec.test.ts fails when that shape and this file differ.
//
//   node --import ./scripts/ts-loader/register.mjs scripts/gen-operator-fixture.mts

import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { signEvidenceReceipt } from '../lib/guard-evidence-receipt.js';
import { hashCanonicalAction } from '../lib/guard-policies.js';
import { buildReceiptAnchorV2 } from '../packages/issue/index.js';

const ISSUED_AT = '2026-06-04T00:00:00Z';
const APPROVED_AT = '2026-06-04T00:01:00Z';
const EXPIRES_AT = '2026-06-04T01:00:00Z';
export const OPERATOR_FIXTURE_DIR = path.join(
  path.dirname(fileURLToPath(import.meta.url)), '..', 'examples', 'tests', 'fixtures',
);

/** Sign one approved, not yet consumed $50,000 payment, as the operator does. */
export function signOperatorFixture(): { document: Record<string, any>; public_key: string } {
  const policy = { policy_id: 'ep:policy:demo-large-payment@v1', policy_hash: `sha256:${'c'.repeat(64)}` };
  const canonicalAction = {
    organization_id: 'org_demo',
    actor_id: 'agent:invoice-bot',
    action_type: 'large_payment_release',
    target_resource_id: 'acct_9f12',
    amount: 50000,
    currency: 'USD',
    ...policy,
    nonce: 'demo-8c1f2a',
    requested_at: ISSUED_AT,
    expires_at: EXPIRES_AT,
  };
  // The signer refuses to sign a lapsed receipt, so sign at a time inside its window.
  const realNow = Date.now;
  Date.now = () => Date.parse(APPROVED_AT) + 1000;
  try {
    const signed = signEvidenceReceipt({
      receiptId: 'ep_demo_8c1f2a',
      issuedAt: ISSUED_AT,
      base: {
        organization_id: canonicalAction.organization_id,
        audience: 'ep:org:org_demo:production',
        action_type: canonicalAction.action_type,
        decision: 'allow_with_signoff',
        enforcement_mode: 'enforce',
        signoff_required: true,
        expires_at: EXPIRES_AT,
        canonical_action: canonicalAction,
        action_hash: hashCanonicalAction(canonicalAction),
        ...policy,
      },
      approved: {
        actor_id: 'operator:iman.schrock',
        created_at: APPROVED_AT,
        after_state: { decided_at: APPROVED_AT, key_class: 'A' },
      },
      rejected: null,
      consumed: null,
    }) as { document: Record<string, any>; public_key: string } | null;
    if (!signed) throw new Error('the operator signer refused the fixture');
    return {
      document: { ...signed.document, anchor: buildReceiptAnchorV2(signed.document.payload) },
      public_key: signed.public_key,
    };
  } finally {
    Date.now = realNow;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const { document, public_key: publicKey } = signOperatorFixture();
  mkdirSync(OPERATOR_FIXTURE_DIR, { recursive: true });
  writeFileSync(path.join(OPERATOR_FIXTURE_DIR, 'operator-receipt.json'), `${JSON.stringify(document, null, 2)}\n`);
  writeFileSync(path.join(OPERATOR_FIXTURE_DIR, 'operator-pubkey.txt'), `${publicKey}\n`);
  console.log(`wrote ${path.relative(process.cwd(), OPERATOR_FIXTURE_DIR)}/operator-receipt.json and operator-pubkey.txt`);
}
