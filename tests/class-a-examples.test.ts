// SPDX-License-Identifier: Apache-2.0
//
// grpc-guard, gateway-authz and the PR kit bind one call. At Class A they take the
// approval as an `assurance_proof`. An embedded `signoff` never counts there, because the
// action they bind has no member `action_type`. Their READMEs say so, and the first
// examples of the two guards run here as they are written.

import crypto from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { block, read, runExample } from './helpers/published-examples.js';
import { createSoftAuthenticator } from './helpers/soft-webauthn-authenticator.js';
import { approvalActionHash, canonicalizeStrictJson } from '../packages/require-receipt/index.js';
import * as grpcGuard from '../packages/grpc-guard/index.mjs';
import * as gatewayAuthz from '../packages/gateway-authz/index.mjs';
import { dispatch, receiptRequestFor } from '../receipt-required-pr-kit/example-dangerous-action.js';

const RP_ID = 'approvals.example.com';
const ORIGIN = `https://${RP_ID}`;
const AUDIENCE = 'ep:org:acme:production';
const issuer = crypto.generateKeyPairSync('ed25519');
const ISSUER = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
const passkey = createSoftAuthenticator();
const APPROVER_KEYS = { cfo: { approver_id: 'ep:approver:cfo', key_class: 'A', public_key: passkey.spkiB64u } };
const sha256 = (value: unknown) => crypto.createHash('sha256').update(canonicalizeStrictJson(value)).digest();

/** The passkey's genuine signature over this digest. */
function sign(digest: Buffer) {
  const { response } = passkey.assert({ challenge: digest.toString('base64url'), origin: ORIGIN, rpId: RP_ID });
  return { authenticator_data: response.authenticatorData, client_data_json: response.clientDataJSON, signature: response.signature };
}

/** A receipt for exactly this action, approved by the person in one of the two forms. */
function receipt(actionType: string, action: unknown, form: 'assurance_proof' | 'embedded signoff') {
  const payload: any = {
    receipt_id: `rcpt_${crypto.randomUUID()}`,
    created_at: new Date().toISOString(),
    audience: AUDIENCE,
    claim: {
      action_type: actionType, outcome: 'allow_with_signoff', approver: 'ep:approver:cfo',
      canonical_action: action, action_hash: approvalActionHash(action),
    },
  };
  if (form === 'assurance_proof') {
    const digest = sha256({
      '@version': 'EP-ASSURANCE-CONTEXT-v1',
      receipt_id: payload.receipt_id,
      claim_hash: `sha256:${sha256(payload.claim).toString('hex')}`,
    });
    payload.assurance_proof = {
      '@version': 'EP-ASSURANCE-PROOF-v1',
      context_hash: `sha256:${digest.toString('hex')}`,
      signoffs: [{ approver_key_id: 'cfo', webauthn: sign(digest) }],
    };
  } else {
    const context = {
      approver: 'ep:approver:cfo', decision: 'approved', action_hash: approvalActionHash(action),
      issued_at: new Date(Date.now() - 1000).toISOString(), expires_at: new Date(Date.now() + 300_000).toISOString(),
    };
    payload.approver_key_id = 'cfo';
    payload.signoff = { context, webauthn: sign(sha256(context)) };
  }
  const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
  return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}

const carrier = (document: unknown) => Buffer.from(JSON.stringify(document)).toString('base64');
const plain = (value: unknown) => JSON.parse(JSON.stringify(value));
const standIns = () => {
  const ids = new Set<string>();
  return {
    process: { env: { EP_ISSUER_SPKI: ISSUER, EP_RECEIPT_AUDIENCE: AUDIENCE } },
    ENROLLED_APPROVER_KEYS: APPROVER_KEYS,
    postgresConsumptionStore: {
      reserve: async (id: string) => !ids.has(id) && Boolean(ids.add(id)),
      commit: async () => true,
      release: async (id: string) => ids.delete(id),
    },
  };
};

type Form = Parameters<typeof receipt>[2];
const GUARDS: [string, (form: Form) => Promise<string>][] = [
  ['packages/grpc-guard/README.md', async (form) => {
    const code = block('packages/grpc-guard/README.md', 'createGrpcReceiptGuard({', 'createServerInterceptor({');
    const { guard } = await runExample(code, { '@emilia-protocol/grpc-guard': grpcGuard }, {
      ...standIns(),
      paymentsProto: {
        Payments: {
          service: {
            releasePayment: {
              path: '/pay.Payments/Release', requestStream: false, responseStream: false,
              requestDeserialize: (bytes: Buffer) => bytes, requestSerialize: (bytes: Buffer) => bytes,
            },
          },
        },
      },
      implementation: { releasePayment() {} },
      server: { addService() {} },
    }, ['guard']);
    const call = { methodPath: '/pay.Payments/Release', requestBytes: new Uint8Array([1, 2, 3]) };
    const { boundAction, canonicalAction } = guard.bindingFor(call);
    const metadata = { 'x-emilia-receipt': carrier(receipt(boundAction, plain(canonicalAction), form)) };
    const decision = await guard.authorize({ ...call, metadata });
    return decision.ok ? 'runs' : decision.reason;
  }],
  ['packages/gateway-authz/README.md', async (form) => {
    const code = block('packages/gateway-authz/README.md', 'createExternalAuthorizer({');
    const { authorizer } = await runExample(code, {
      '@emilia-protocol/gateway-authz': gatewayAuthz,
      'node:http': { createServer: () => ({ listen() {} }) },
    }, standIns(), ['authorizer']);
    const request = { method: 'POST', path: '/v1/payments', bodyBytes: Buffer.from('{"amount":1}'), headers: {} };
    const { boundAction, canonicalAction } = authorizer.bindingFor(request);
    const headers = { 'x-emilia-receipt': carrier(receipt(boundAction, plain(canonicalAction), form)) };
    const decision = await authorizer.authorize({ ...request, headers });
    return decision.ok ? 'runs' : decision.reason;
  }],
  ['receipt-required-pr-kit/README.md', async (form) => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('EMILIA_TRUSTED_KEYS', ISSUER);
    vi.stubEnv('EMILIA_AUDIENCE', AUDIENCE);
    vi.stubEnv('EMILIA_APPROVER_KEYS_JSON', JSON.stringify(APPROVER_KEYS));
    vi.stubEnv('EMILIA_RP_ID', RP_ID);
    vi.stubEnv('EMILIA_ALLOWED_ORIGINS', ORIGIN);
    const asked = receiptRequestFor('delete_all_records', { table: 'customers' })!;
    const answer = await dispatch('delete_all_records', { table: 'customers' }, receipt(asked.action_type, asked.canonical_action, form));
    return answer.body.ran ? 'runs' : answer.body.rejected.reason;
  }],
];

afterEach(() => { vi.unstubAllEnvs(); });

describe('Class A where one call is bound', () => {
  it.each(GUARDS)('%s: an assurance_proof runs the call, an embedded signoff does not', async (readme, present) => {
    expect(await present('assurance_proof')).toBe('runs');
    expect(await present('embedded signoff')).toBe('assurance_action_mismatch');
    for (const part of ['`assurance_proof`', 'examples/mcp/_kit.mts', '`signoff`', '`assurance_action_mismatch`']) expect(read(readme)).toContain(part);
  });
});
