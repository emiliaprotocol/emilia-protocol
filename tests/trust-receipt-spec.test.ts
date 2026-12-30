// SPDX-License-Identifier: Apache-2.0
//
// docs/trust-receipt-spec.md tells an implementer how to build a receipt. This
// suite does what the page says, with the page's own JSON, and hands the result
// to the shipped verifiers. If a member is renamed on either side, it fails.
//
// The signing side deliberately uses no repository helper: the canonical bytes
// and the anchor below are written from the page's sections 3 to 5.

import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { verifyReceipt } from '../packages/verify/index.js';
import { verifyReceipt as verifyReceiptWeb } from '../packages/verify/web.js';
import { makeReceiptGate, verifyEmiliaReceipt } from '../packages/require-receipt/index.js';
import { signEvidenceReceipt, _resetForTesting } from '../lib/guard-evidence-receipt.js';
import { receiptAudience, RECEIPT_ENVIRONMENTS } from '../lib/receipt-audience.js';
import { signOperatorFixture } from '../scripts/gen-operator-fixture.mjs';

const read = (file: string) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const page = read('docs/trust-receipt-spec.md');
const sitePage = read('app/spec/trust-receipt/page.tsx');

/** The first JSON block under a `## <section>.` heading. */
function example(section: number): any {
  const body = page.split(/^## /m).find((part) => part.startsWith(`${section}.`)) ?? '';
  return JSON.parse(/```json\n([\s\S]*?)```/.exec(body)?.[1] ?? 'null');
}
const documentExample = example(1);
const payloadExample = example(2);
const OUTCOMES = String(payloadExample.claim.outcome).split(' | ');

// Section 3.
function canonicalize(value: any): string {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}
const sha256 = (...parts: (string | Buffer)[]) => crypto.createHash('sha256')
  .update(Buffer.concat(parts.map((part) => Buffer.from(part as string)))).digest('hex');

const issuer = crypto.generateKeyPairSync('ed25519');
const publicKey = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');

/**
 * Fill in the page's payload the way an issuer would: real times, one outcome,
 * a real digest. Only values change. A member the page does not show is never
 * added, and one it shows is never renamed.
 */
function issue(outcome = 'allow'): any {
  const payload = structuredClone(payloadExample);
  const now = Date.now();
  if ('issued_at' in payload) payload.issued_at = new Date(now - 1000).toISOString();
  if ('created_at' in payload) payload.created_at = new Date(now - 1000).toISOString();
  if ('expires_at' in payload) payload.expires_at = new Date(now + 15 * 60_000).toISOString();
  if (payload.authorization?.approved_at) payload.authorization.approved_at = new Date(now - 500).toISOString();
  payload.receipt_id = `ep_${crypto.randomUUID()}`;
  payload.claim.outcome = outcome;
  if ('action_hash' in payload.claim) {
    payload.claim.action_hash = `sha256:${sha256(canonicalize(payload.claim.canonical_action))}`;
  }
  return payload;
}

/** Sections 1, 4 and 5: the page's document around a payload, genuinely signed. */
function sign(payload: any, { anchored = false } = {}): any {
  const receipt = structuredClone(documentExample);
  receipt.payload = payload;
  receipt.signature.value = crypto.sign(null, Buffer.from(canonicalize(payload)), issuer.privateKey).toString('base64url');
  if (!anchored) {
    delete receipt.anchor;
    return receipt;
  }
  const leaf = sha256(Buffer.from([0x00]), canonicalize(payload));
  const [left, right] = [sha256('an earlier leaf'), sha256('a later branch')];
  receipt.anchor.leaf_hash = leaf;
  receipt.anchor.merkle_proof = [{ hash: left, position: 'left' }, { hash: right, position: 'right' }];
  receipt.anchor.merkle_root = sha256(Buffer.from([0x01]), sha256(Buffer.from([0x01]), left, leaf), right);
  return receipt;
}

/** A relying party that is named by the page's example and binds the exact action, not only its type. */
const accept = (receipt: any, options: Record<string, unknown> = {}): any => verifyEmiliaReceipt(receipt, {
  trustedKeys: [publicKey],
  audience: payloadExample.audience,
  action: 'payment.release',
  requiredFields: ['action_type', 'amount', 'destination', 'currency'],
  ...options,
});

describe('docs/trust-receipt-spec.md builds a receipt the verifiers accept', () => {
  it('verifies the page\'s own example, freshly issued and signed as described', async () => {
    for (const anchored of [false, true]) {
      const receipt = sign(issue(), { anchored });
      expect(verifyReceipt(receipt, publicKey)).toMatchObject({ valid: true, checks: { anchor: anchored || null } });
      expect((await verifyReceiptWeb(receipt, publicKey)).valid).toBe(true);
      expect(accept(receipt)).toMatchObject({ ok: true, outcome: 'allow' });
    }
  });

  it('runs once through a gate', async () => {
    const receipt = sign(issue());
    const gate = makeReceiptGate({ action: 'payment.release', trustedKeys: [publicKey], audience: payloadExample.audience });
    expect((await gate.run(receipt, {}, () => 'released')).ok).toBe(true);
    const replay: any = await gate.run(receipt, {}, () => 'released twice');
    expect(replay.body.rejected.reason).toBe('replay_refused');
  });

  it('accepts and refuses the outcomes the page lists as described', () => {
    expect(OUTCOMES).toEqual(['allow', 'allow_with_signoff', 'deny']);
    expect(OUTCOMES.map((outcome) => accept(sign(issue(outcome))).reason ?? 'accepted'))
      .toEqual(['accepted', 'accepted', 'outcome_not_accepted']);
  });

  it('shows the same two examples on the website', () => {
    const literal = (name: string) => JSON.parse(new RegExp(`const ${name} = \`([\\s\\S]*?)\`;`).exec(sitePage)?.[1] ?? 'null');
    expect(literal('DOC')).toEqual(documentExample);
    expect(literal('PAYLOAD')).toEqual(payloadExample);
  });
});

describe('each member the page names is the one the verifier reads', () => {
  const rename = (from: string, to: string) => (target: any) => { target[to] = target[from]; delete target[from]; };
  const cases: [string, (payload: any) => void, string][] = [
    ['audience', (payload) => { payload.audience = 'ep:org:somebody-else:production'; }, 'audience_mismatch'],
    ['audience', rename('audience', 'aud'), 'audience_missing'],
    ['created_at', rename('created_at', 'issued_at'), 'receipt_expired'],
    ['expires_at', (payload) => { payload.expires_at = new Date(Date.now() - 1).toISOString(); }, 'receipt_expired'],
    ['claim.action_type', (payload) => rename('action_type', 'action')(payload.claim), 'action_mismatch'],
    ['claim.outcome', (payload) => rename('outcome', 'decision')(payload.claim), 'outcome_not_accepted'],
    ['claim.canonical_action', (payload) => rename('canonical_action', 'context')(payload.claim), 'signed_action_required'],
    ['claim.action_hash', (payload) => { delete payload.claim.action_hash; }, 'signed_action_hash_mismatch'],
    ['authorization', rename('authorization', 'approval'), 'approval_not_recorded'],
    ['authorization', (payload) => { payload.authorization.status = 'pending_signoff'; }, 'approval_not_granted'],
  ];

  for (const [member, change, reason] of cases) {
    it(`${member}: authentic but refused when it is missing or says no (${reason})`, () => {
      const payload = issue('allow_with_signoff');
      change(payload);
      const receipt = sign(payload);
      expect(verifyReceipt(receipt, publicKey).valid).toBe(true);
      expect(accept(receipt)).toMatchObject({ ok: false, reason });
      // The page's table documents this member under this name.
      expect(page).toMatch(new RegExp(`^\\| .*\`${member.replace('.', '\\.')}\``, 'm'));
    });
  }

  it('audience: section 2.1 shows the format the hosted service writes and every refusal', () => {
    const section = /^### 2\.1 [\s\S]*?(?=^## )/m.exec(page)?.[0] ?? '';
    const format = /```\n(.+)\n```/.exec(section)?.[1] ?? '';
    for (const environment of RECEIPT_ENVIRONMENTS) {
      expect(section).toContain(`\`${environment}\``);
      expect(receiptAudience('<organization id>', environment)).toBe(format.replace('<environment>', environment));
    }
    expect(payloadExample.audience).toBe(receiptAudience('acme', 'production'));
    const { audience, ...unnamed } = issue();
    const answers = [
      accept(sign({ ...unnamed, audience: [audience] })),
      accept(sign({ ...unnamed, audience }), { audience: undefined }),
      accept(sign(unnamed)),
    ].map(({ reason }) => reason);
    expect(answers).toEqual(['audience_mismatch', 'audience_unpinned', 'audience_missing']);
    for (const reason of answers) expect(section).toContain(`\`${reason}\``);
  });

  it('receipt_id: a gate refuses a receipt without it', async () => {
    const payload = issue();
    delete payload.receipt_id;
    const gate = makeReceiptGate({ action: 'payment.release', trustedKeys: [publicKey], audience: payloadExample.audience });
    const refused: any = await gate.run(sign(payload), {}, () => 'released');
    expect(refused.body.rejected.reason).toBe('missing_receipt_id');
  });

  it('anchor.alg: an anchor without it is refused unless the caller opts in', () => {
    const receipt = sign(issue(), { anchored: true });
    delete receipt.anchor.alg;
    expect(verifyReceipt(receipt, publicKey)).toMatchObject({ valid: false, checks: { signature: true, anchor: false } });
  });

  it('a fraction in the payload is refused, as section 3 says', () => {
    const payload = issue();
    payload.claim.canonical_action.amount = 50000.5;
    expect(accept(sign(payload)).reason).toBe('payload_outside_ijson_profile');
  });
});

describe('the operator signs what the public surfaces show', () => {
  const originalKey = process.env.EP_COMMIT_SIGNING_KEY;
  beforeEach(() => {
    _resetForTesting();
    process.env.EP_COMMIT_SIGNING_KEY = crypto.randomBytes(32).toString('base64');
  });
  afterEach(() => {
    _resetForTesting();
    if (originalKey === undefined) delete process.env.EP_COMMIT_SIGNING_KEY;
    else process.env.EP_COMMIT_SIGNING_KEY = originalKey;
    vi.restoreAllMocks();
  });

  it('examples/tests/fixtures/operator-receipt.json is what the operator signs today', () => {
    const document = JSON.parse(read('examples/tests/fixtures/operator-receipt.json'));
    const key = read('examples/tests/fixtures/operator-pubkey.txt').trim();
    expect(document.payload).toEqual(signOperatorFixture().document.payload);
    expect(verifyReceipt(document, key)).toMatchObject({ valid: true, checks: { signature: true, anchor: true } });
    const demand = { trustedKeys: [key], action: 'large_payment_release', requiredFields: ['amount', 'target_resource_id'] };
    const inTime = () => Date.parse(document.payload.created_at) + 60_000;
    expect(verifyEmiliaReceipt(document, { ...demand, audience: 'ep:org:org_demo:production', now: inTime }))
      .toMatchObject({ ok: true, outcome: 'allow_with_signoff' });
    // It is for one organization, so whoever does not name that one does not accept it.
    expect(verifyEmiliaReceipt(document, { ...demand, now: inTime })).toMatchObject({ ok: false, reason: 'audience_unpinned' });
  });

  it('app/auditors: every payload path in the field list resolves in a signed receipt', () => {
    const at = (offset: number) => new Date(Date.now() + offset).toISOString();
    const signed: any = signEvidenceReceipt({
      receiptId: 'tr_1',
      issuedAt: at(-60_000),
      audience: 'ep:org:org_1:production',
      base: {
        action_type: 'large_payment_release', decision: 'allow_with_signoff', enforcement_mode: 'enforce',
        policy_id: 'p1', policy_hash: 'sha256:c', action_hash: 'sha256:d', signoff_required: true,
        expires_at: at(600_000), canonical_action: { action_type: 'large_payment_release', amount: 50000 },
      },
      approved: { actor_id: 'approver_jane', created_at: at(-30_000), after_state: { decided_at: at(-30_000), key_class: 'A' } },
      rejected: null,
      consumed: null,
    });
    const paths = [...read('app/auditors/page.tsx').matchAll(/\['(payload\.[a-z_.]+)'/g)].map((match) => match[1]);
    expect(paths).toContain('payload.receipt_id');
    for (const path of paths) {
      const value = path.split('.').reduce((node: any, key) => node?.[key], signed.document);
      expect(value, `${path} is not a member of the signed receipt`).toEqual(expect.any(String));
    }
  });
});
