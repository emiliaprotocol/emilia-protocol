// SPDX-License-Identifier: Apache-2.0

import crypto from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createReceiptRequiredEdgeHandler } from '../packages/require-receipt/src/edge.js';
import { approvalActionHash } from '../packages/require-receipt/src/acquisition.js';
import { canonicalizeStrictJson } from '../packages/require-receipt/src/strict-json.js';
import worker, { ReceiptConsumption } from '../examples/receipt-required-gateways/cloudflare/worker.js';

const authorization = Object.freeze({
  authorization_endpoint: 'https://authorize.example.test/v1/approvals',
  flow: 'EP-APPROVAL-v1',
});

const baseOptions = {
  action: 'payment.release',
  actionHash: `sha256:${'a'.repeat(64)}`,
  authorization,
  requiredFields: ['action_type', 'amount', 'currency', 'beneficiary_account_hash'],
  caidSelector: { field: 'action_caid' },
};

function request(headers: Record<string, string | string[]> = {}, extra: Record<string, unknown> = {}) {
  return {
    method: 'POST',
    url: 'https://merchant.example.test/v1/payments/release',
    headers: {
      'content-length': '0',
      ...headers,
    },
    bodyByteLength: 0,
    ...extra,
  };
}

/** The proof header for a receipt with this payload. The signature is the injected verifier's concern. */
function carrier(payload: Record<string, unknown> = { claim: { outcome: 'allow' } }): string {
  return Buffer.from(JSON.stringify({ '@version': 'EP-RECEIPT-v1', payload }), 'utf8').toString('base64');
}

describe('runtime-neutral Receipt Required edge enforcement', () => {
  it('returns a strict RFC 7807 428 challenge with acquisition and parameter metadata', async () => {
    const verifyReceipt = vi.fn();
    const authorize = createReceiptRequiredEdgeHandler({ ...baseOptions, verifyReceipt });

    const result = await authorize(request());

    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected refusal');
    expect(result.status).toBe(428);
    expect(result.headers['content-type']).toBe('application/problem+json');
    expect(result.headers['cache-control']).toBe('no-store');
    expect(result.headers['receipt-required']).toContain('action="payment.release"');
    expect(result.headers['receipt-required']).toContain('authorization_endpoint="https://authorize.example.test/v1/approvals"');
    expect(result.headers['receipt-required']).toContain('flow="EP-APPROVAL-v1"');
    expect(result.body).toMatchObject({
      type: 'https://emiliaprotocol.ai/errors/emilia_receipt_required',
      title: 'EMILIA Receipt Required',
      status: 428,
      required: {
        action: 'payment.release',
        action_hash: baseOptions.actionHash,
        authorization,
        required_fields: baseOptions.requiredFields,
        caid_selector: baseOptions.caidSelector,
        proof_header: 'X-EMILIA-Receipt',
      },
    });
    expect(verifyReceipt).not.toHaveBeenCalled();
  });

  it('verifies the exact edge-bound action, atomically consumes, and strips proof upstream', async () => {
    const verifyReceipt = vi.fn(async () => ({
      ok: true,
      receipt_id: 'rct_0123456789abcdef',
      action: 'payment.release',
    }));
    const consume = vi.fn(async () => true);
    const authorize = createReceiptRequiredEdgeHandler({ ...baseOptions, verifyReceipt, consume });

    const result = await authorize(request({
      'x-emilia-receipt': carrier(),
      'x-client-header': 'kept-by-the-real-proxy',
    }));

    expect(result).toEqual({
      ok: true,
      status: 200,
      upstream: {
        method: 'POST',
        url: 'https://merchant.example.test/v1/payments/release',
        redirect: 'manual',
        remove_headers: ['x-emilia-receipt'],
        set_headers: {
          'x-emilia-verified-action': 'payment.release',
          'x-emilia-verified-receipt-id': 'rct_0123456789abcdef',
        },
      },
      authorization: {
        action: 'payment.release',
        receipt_id: 'rct_0123456789abcdef',
        consumption: 'consumed',
      },
    });
    expect(verifyReceipt).toHaveBeenCalledWith(carrier(), expect.objectContaining({
      action: 'payment.release',
      action_hash: baseOptions.actionHash,
      required_fields: baseOptions.requiredFields,
      caid_selector: baseOptions.caidSelector,
      request: {
        method: 'POST',
        url: 'https://merchant.example.test/v1/payments/release',
        body_bytes: 0,
      },
    }));
    expect(consume).toHaveBeenCalledWith('rct_0123456789abcdef', expect.objectContaining({
      action: 'payment.release',
    }));
  });

  it('projects a variable request body and binds verification to its exact hash', async () => {
    const observed = {
      action_type: 'payment.release',
      amount: 200,
      currency: 'USD',
      beneficiary_account_hash: `sha256:${'b'.repeat(64)}`,
      action_caid: `canactid:1:payment.release.1:jcs-sha256:${'A'.repeat(43)}`,
    };
    const verifyReceipt = vi.fn(async (_carrier, context) => ({
      ok: true,
      receipt_id: 'rct_projected_action',
      action: context.action,
    }));
    const authorize = createReceiptRequiredEdgeHandler({
      ...baseOptions,
      actionHash: undefined,
      projectAction: async (input) => JSON.parse(await (input as Request).clone().text()),
      verifyReceipt,
    });
    const input = new Request('https://merchant.example.test/v1/payments/release', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-emilia-receipt': carrier(),
      },
      body: JSON.stringify(observed),
    });
    const result = await authorize(input);
    expect(result.ok).toBe(true);
    expect(verifyReceipt).toHaveBeenCalledWith(carrier(), expect.objectContaining({
      action_hash: approvalActionHash(observed),
      observed_action: observed,
    }));
  });

  it('fails closed and exposes only stable reason codes on verifier failures', async () => {
    for (const verifyReceipt of [
      vi.fn(async () => ({ ok: false, reason: 'signature_invalid', secret: 'do-not-leak' })),
      vi.fn(async () => { throw new Error('HSM hostname and credential leaked here'); }),
      vi.fn(async () => ({ ok: true, receipt_id: 'rct_1', action: 'different.action' })),
    ]) {
      const authorize = createReceiptRequiredEdgeHandler({ ...baseOptions, verifyReceipt });
      const result = await authorize(request({ 'x-emilia-receipt': carrier() }));
      expect(result.ok).toBe(false);
      if (result.ok) throw new Error('expected refusal');
      expect(JSON.stringify(result)).not.toContain('do-not-leak');
      expect(JSON.stringify(result)).not.toContain('HSM hostname');
      expect(result.body.rejected?.reason).toMatch(/^(signature_invalid|verifier_unavailable|action_binding_mismatch)$/);
    }
  });

  it('names a recorded refusal of the approval instead of a generic rejection', async () => {
    for (const reason of ['approval_already_consumed', 'approval_not_granted', 'approval_not_recorded', 'assurance_decision_not_approved']) {
      const authorize = createReceiptRequiredEdgeHandler({
        ...baseOptions,
        verifyReceipt: vi.fn(async () => ({ ok: false, reason })),
      });
      const result = await authorize(request({ 'x-emilia-receipt': carrier() }));
      expect(result.ok).toBe(false);
      if (result.ok) throw new Error('expected refusal');
      expect(result.body.rejected?.reason).toBe(reason);
    }
  });

  // A verifier that checks only the signature accepts every one of these. The
  // handler reads the approval itself, before it consumes or forwards anything.
  it('applies the approval rule itself to whatever the injected verifier accepts', async () => {
    const signoff = { outcome: 'allow_with_signoff' };
    const cases: [Record<string, unknown>, string | null, string | null][] = [
      // payload, reason by default, reason with allowUnrecordedApproval
      [{ claim: { outcome: 'allow' } }, null, null],
      [{ claim: signoff, authorization: { status: 'approved', signoff_required: true } }, null, null],
      [{ claim: signoff }, 'approval_not_recorded', null],
      [{ claim: signoff, authorization: { signoff_required: true } }, 'approval_not_recorded', null],
      [{ claim: signoff, authorization: { status: 'denied' } }, 'approval_not_granted', 'approval_not_granted'],
      [{ claim: signoff, authorization: { status: 'pending_signoff' } }, 'approval_not_granted', 'approval_not_granted'],
      [{ claim: signoff, authorization: { status: 'withdrawn' } }, 'approval_not_granted', 'approval_not_granted'],
      [{ claim: { outcome: 'allow' }, authorization: { status: 'consumed' } }, 'approval_already_consumed', 'approval_already_consumed'],
      [{ claim: signoff, signoff: { context: { decision: 'denied' } } }, 'assurance_decision_not_approved', 'assurance_decision_not_approved'],
    ];
    for (const [payload, byDefault, optedOut] of cases) {
      for (const [options, reason] of [
        [{}, byDefault], [{ assuranceClass: 'class_a' }, byDefault], [{ allowUnrecordedApproval: true }, optedOut],
        [{ allowUnrecordedApproval: 'true' }, byDefault],
      ] as [Record<string, unknown>, string | null][]) {
        for (const [proof, extra] of [[carrier(payload), {}], ['cmVmZXJlbmNl', { payload }]] as [string, Record<string, unknown>][]) {
          const consume = vi.fn(async () => true);
          const authorize = createReceiptRequiredEdgeHandler({
            ...baseOptions,
            ...options,
            verifyReceipt: vi.fn(async () => ({ ok: true, receipt_id: 'rct_1', action: 'payment.release', ...extra })),
            consume,
          } as any);
          const result = await authorize(request({ 'x-emilia-receipt': proof }));
          const label = JSON.stringify([payload, options, extra]);
          expect(result.ok, label).toBe(reason === null);
          if (!result.ok) expect(result.body.rejected?.reason, label).toBe(reason);
          expect(consume, label).toHaveBeenCalledTimes(reason === null ? 1 : 0);
        }
      }
    }
  });

  it('refuses an accepted carrier whose payload it cannot read', async () => {
    const encoded = (text: string) => Buffer.from(text, 'utf8').toString('base64');
    for (const [proof, extra] of [
      ['cmVmZXJlbmNl', {}], // not JSON, and the verifier returned no payload
      [encoded('[]'), {}],
      [encoded('{"payload":null}'), {}],
      [encoded('{"payload":{"claim":{}},"payload":{"claim":{}}}'), {}], // two answers to one question
      [carrier(), { payload: null }],
      [carrier(), { payload: 'approved' }],
    ] as [string, Record<string, unknown>][]) {
      const authorize = createReceiptRequiredEdgeHandler({
        ...baseOptions,
        allowUnrecordedApproval: true,
        verifyReceipt: vi.fn(async () => ({ ok: true, receipt_id: 'rct_1', action: 'payment.release', ...extra })),
      } as any);
      const result = await authorize(request({ 'x-emilia-receipt': proof }));
      expect(result.ok, proof).toBe(false);
      if (!result.ok) expect(result.body.rejected?.reason, proof).toBe('malformed_receipt');
    }
  });

  it('requires an exact true result from atomic consumption and rejects missing receipt identity', async () => {
    const outcomes = [
      { verified: { ok: true, action: 'payment.release' }, consume: vi.fn(async () => true), reason: 'missing_receipt_id' },
      { verified: { ok: true, action: 'payment.release', receipt_id: 'rct_1' }, consume: vi.fn(async () => false), reason: 'replay_refused' },
      { verified: { ok: true, action: 'payment.release', receipt_id: 'rct_1' }, consume: vi.fn(async () => { throw new Error('db down'); }), reason: 'consumption_store_unavailable' },
    ];
    for (const entry of outcomes) {
      const authorize = createReceiptRequiredEdgeHandler({
        ...baseOptions,
        verifyReceipt: vi.fn(async () => entry.verified),
        consume: entry.consume,
      });
      const result = await authorize(request({ 'x-emilia-receipt': carrier() }));
      expect(result.ok).toBe(false);
      if (result.ok) throw new Error('expected refusal');
      expect(result.body.rejected?.reason).toBe(entry.reason);
    }
  });

  it('rejects ambiguous, oversized, or control-character headers before verification', async () => {
    const verifyReceipt = vi.fn();
    const authorize = createReceiptRequiredEdgeHandler({
      ...baseOptions,
      verifyReceipt,
      maxHeaderBytes: 128,
      maxReceiptBytes: 16,
    });

    const cases = [
      request({ 'x-emilia-receipt': ['first', 'second'] }),
      request({ 'x-emilia-receipt': 'x'.repeat(17) }),
      request({ 'x-emilia-receipt': 'valid', 'x-long': 'y'.repeat(160) }),
      request({ 'x-emilia-receipt': 'valid\r\nforwarded: forged' }),
    ];
    const reasons: string[] = [];
    for (const input of cases) {
      const result = await authorize(input);
      expect(result.ok).toBe(false);
      if (!result.ok) reasons.push(result.body.rejected?.reason || '');
    }
    expect(reasons).toEqual([
      'ambiguous_proof_header',
      'receipt_header_too_large',
      'request_headers_too_large',
      'request_header_invalid',
    ]);
    expect(verifyReceipt).not.toHaveBeenCalled();
  });

  it('measures a cloned request body and refuses bodies that exceed the configured bound', async () => {
    const verifyReceipt = vi.fn();
    const authorize = createReceiptRequiredEdgeHandler({
      ...baseOptions,
      verifyReceipt,
      maxBodyBytes: 4,
    });
    const input = new Request('https://merchant.example.test/v1/payments/release', {
      method: 'POST',
      headers: { 'x-emilia-receipt': 'ZXhhY3Q=' },
      body: '12345',
    });

    const result = await authorize(input);

    expect(result.ok).toBe(false);
    if (result.ok) throw new Error('expected refusal');
    expect(result.body.rejected?.reason).toBe('request_body_too_large');
    expect(verifyReceipt).not.toHaveBeenCalled();
    expect(await input.text()).toBe('12345');
  });

  it('rejects unsafe discovery and invalid limits at construction time', () => {
    const verifyReceipt = vi.fn();
    expect(() => createReceiptRequiredEdgeHandler({
      ...baseOptions,
      authorization: { ...authorization, authorization_endpoint: 'http://authorize.example.test/v1/approvals' },
      verifyReceipt,
    })).toThrow('authorization_endpoint_unsafe');
    expect(() => createReceiptRequiredEdgeHandler({
      ...baseOptions,
      authorization: { ...authorization, extra: true },
      verifyReceipt,
    })).toThrow('authorization_not_closed');
    expect(() => createReceiptRequiredEdgeHandler({ ...baseOptions, maxBodyBytes: 0, verifyReceipt }))
      .toThrow('maxBodyBytes_invalid');
    expect(() => createReceiptRequiredEdgeHandler({
      ...baseOptions,
      actionHash: undefined,
      verifyReceipt,
    })).toThrow('projectAction_required_for_material_binding');
  });
});

describe('Cloudflare Worker reference verifier', () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  const NodeRequest = globalThis.Request;
  const issuer = crypto.generateKeyPairSync('ed25519');
  const action = {
    action_type: 'payment.release',
    amount: 200,
    currency: 'USD',
    beneficiary_account_hash: `sha256:${'b'.repeat(64)}`,
  };

  /** Send one genuinely signed receipt through the Worker to a stub upstream. */
  async function send(receiptId: string, members: Record<string, unknown>, settings: Record<string, string> = {}) {
    const upstream = vi.fn(async (_request: Request) => new Response('released', { status: 200 }));
    vi.stubGlobal('fetch', upstream);
    // The Workers runtime streams a request body without the `duplex` member
    // that Node insists on.
    vi.stubGlobal('Request', class extends NodeRequest {
      constructor(input: RequestInfo | URL, init?: RequestInit) {
        super(input, init?.body ? { ...init, duplex: 'half' } as RequestInit : init);
      }
    });
    const payload = {
      receipt_id: receiptId,
      created_at: new Date(Date.now() - 1000).toISOString(),
      claim: {
        action_type: action.action_type,
        outcome: 'allow_with_signoff',
        canonical_action: action,
        action_hash: approvalActionHash(action),
      },
      ...members,
    };
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
    const receipt = { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
    const consumed = new Map<string, unknown>();
    const durable = new ReceiptConsumption({
      storage: {
        transaction: async (run: (tx: unknown) => Promise<void>) => run({
          get: async (key: string) => consumed.get(key),
          put: async (key: string, entry: unknown) => { consumed.set(key, entry); },
        }),
      },
    } as never);
    const response = await worker.fetch(new Request('https://edge.example.test/v1/payments/release', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-emilia-receipt': Buffer.from(JSON.stringify(receipt)).toString('base64'),
      },
      body: JSON.stringify(action),
    }), {
      UPSTREAM_ORIGIN: 'https://merchant.example.test',
      EP_ACTION: action.action_type,
      EP_AUTHORIZATION_ENDPOINT: authorization.authorization_endpoint,
      EP_REQUIRED_FIELDS: JSON.stringify(Object.keys(action)),
      EP_TRUSTED_KEYS: JSON.stringify([issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url')]),
      ...settings,
      RECEIPT_CONSUMPTION: {
        idFromName: (name: string) => name,
        get: () => ({ fetch: (url: string, init: RequestInit) => durable.fetch(new Request(url, init)) }),
      },
    } as never);
    return { response, upstream, consumed };
  }

  it('forwards an approved receipt once and consumes it', async () => {
    const { response, upstream, consumed } = await send('rct_approved', {
      authorization: { status: 'approved', signoff_required: true },
    });
    expect(response.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
    expect(consumed.size).toBe(1);
  });

  it('forwards only a receipt that is for this gateway', async () => {
    const approved = { authorization: { status: 'approved', signoff_required: true } };
    const OURS = 'ep:org:acme:production';
    for (const [members, setting, reason] of [
      [{ audience: OURS }, { EP_RECEIPT_AUDIENCE: JSON.stringify([OURS]) }, null],
      [{ audience: 'ep:org:mallory:production' }, { EP_RECEIPT_AUDIENCE: JSON.stringify([OURS]) }, 'audience_mismatch'],
      [{ audience: OURS }, {}, 'audience_unpinned'],
      [{}, { EP_RECEIPT_AUDIENCE: JSON.stringify([OURS]) }, 'audience_missing'],
    ] as const) {
      const { response, upstream, consumed } = await send('rct_audience', { ...approved, ...members }, setting as Record<string, string>);
      expect(response.status).toBe(reason ? 428 : 200);
      if (reason) expect((await response.json()).rejected.reason).toBe(reason);
      expect(upstream).toHaveBeenCalledTimes(reason ? 0 : 1);
      expect(consumed.size).toBe(reason ? 0 : 1);
    }
  });

  it('refuses a receipt that records its approval as open or refused, or not at all', async () => {
    for (const [members, reason] of [
      [{ authorization: { status: 'pending_signoff', signoff_required: true } }, 'approval_not_granted'],
      [{ authorization: { status: 'denied' } }, 'approval_not_granted'],
      [{ signoff: { context: { decision: 'denied' } } }, 'assurance_decision_not_approved'],
      [{}, 'approval_not_recorded'],
    ] as const) {
      const { response, upstream, consumed } = await send('rct_not_approved', members);
      expect(response.status).toBe(428);
      expect((await response.json()).rejected).toEqual({ reason });
      expect(upstream).not.toHaveBeenCalled();
      expect(consumed.size).toBe(0);
    }
  });
});
