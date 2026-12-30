// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { contextHashHex } from '../lib/webauthn.ts';
import { deriveApprovalStatus } from '../lib/approval-acquisition/evidence.ts';
import type { ApprovalAcquisitionRow } from '../lib/approval-acquisition/store.ts';
import { buildPaymentReleaseActionIdentity } from '../lib/approval-acquisition/contract.ts';
import { hashCanonicalAction } from '../lib/guard-policies.ts';
import {
  approvalActionHash,
  evaluateReceiptAssurance,
  verifyEmiliaReceipt,
} from '@emilia-protocol/require-receipt';

const PAYMENT_MATERIAL = {
  action_type: 'payment.release',
  amount_usd: 200,
  currency: 'USD',
  payment_instruction_id: 'payment:bike:0001',
  beneficiary_account_hash: `sha256:${'b'.repeat(64)}`,
  counterparty_name: 'Bicycle Shop',
};
const IDENTITY = buildPaymentReleaseActionIdentity(PAYMENT_MATERIAL);
if (!IDENTITY.ok) throw new Error(IDENTITY.detail);
const CAID = IDENTITY.actionCaid;
const EXACT_ACTION = { ...PAYMENT_MATERIAL, action_caid: CAID };
const EXACT_HASH = approvalActionHash(EXACT_ACTION);

function sourceAction(tenantId = 'tenant-a', environment = 'production') {
  return {
    action_type: 'large_payment_release',
    target_resource_id: 'payment:bike:0001',
    amount: 200,
    currency: 'USD',
    counterparty_name: 'Bicycle Shop',
    payment_destination_hash: `sha256:${'b'.repeat(64)}`,
    action_caid: CAID,
    acquisition_scope: {
      tenant_id: tenantId,
      environment,
      request_id: `apr_${'a'.repeat(32)}`,
      request_digest: `sha256:${'4'.repeat(64)}`,
      action_hash: EXACT_HASH,
      action_caid: CAID,
      challenge_hash: `sha256:${'5'.repeat(64)}`,
    },
  };
}
// The digest the approver's device signs: the source Trust Receipt action.
const INNER_HASH = hashCanonicalAction(sourceAction());
const WINDOW = { issued_at: '2026-07-21T19:05:00.000Z', expires_at: '2026-07-21T19:15:00.000Z' };

function row(overrides: Partial<ApprovalAcquisitionRow> = {}): ApprovalAcquisitionRow {
  return {
    request_id: `apr_${'a'.repeat(32)}`,
    tenant_id: 'tenant-a',
    environment: 'production',
    requester_key_id: 'key-a',
    producer_key_id: 'key-a',
    idempotency_digest: `sha256:${'3'.repeat(64)}`,
    request_digest: `sha256:${'4'.repeat(64)}`,
    challenge_hash: `sha256:${'5'.repeat(64)}`,
    action_hash: EXACT_HASH,
    action_caid: CAID,
    action: EXACT_ACTION,
    approver_id: 'approver@example.test',
    poll_token_hash: `sha256:${'6'.repeat(64)}`,
    poll_token_key_id: '2026-07-v1',
    poll_token_ciphertext: 'ciphertext',
    poll_token_iv: 'iv',
    poll_token_tag: 'tag',
    status: 'pending',
    reconciliation_state: 'not_required',
    refusal_code: null,
    receipt_id: 'tr_receipt_1',
    signoff_id: 'so_signoff_1',
    receipt_action_hash: INNER_HASH,
    indeterminate_at: null,
    reconciled_at: null,
    refused_at: null,
    expires_at: '2026-07-21T20:00:00.000Z',
    created_at: '2026-07-21T19:00:00.000Z',
    updated_at: '2026-07-21T19:00:01.000Z',
    ...overrides,
  };
}

function timeline({
  approved = true,
  rejected = false,
  portable = true,
  assertion = null as any,
  tenantId = 'tenant-a',
  environment = 'production',
  requesterKeyId = 'key-a',
} = {}) {
  const context = {
    nonce: 'so_signoff_1',
    approver: 'approver@example.test',
    action_hash: INNER_HASH,
    ...WINDOW,
    decision: approved ? 'approved' : 'denied',
  };
  const events: any[] = [
    {
      event_type: 'guard.trust_receipt.created',
      actor_id: `ep:cloud-key:${requesterKeyId}`,
      created_at: '2026-07-21T19:00:02.000Z',
      after_state: {
        organization_id: tenantId,
        acquisition_tenant_id: tenantId,
        acquisition_environment: environment,
        acquisition_request_id: `apr_${'a'.repeat(32)}`,
        acquisition_request_digest: `sha256:${'4'.repeat(64)}`,
        acquisition_action_hash: EXACT_HASH,
        acquisition_action_caid: CAID,
        acquisition_challenge_hash: `sha256:${'5'.repeat(64)}`,
        action_type: 'large_payment_release',
        action_hash: INNER_HASH,
        signoff_required: true,
        required_assurance: 'A',
        decision: 'allow_with_signoff',
        enforcement_mode: 'enforce',
        expires_at: '2026-07-21T20:00:00.000Z',
        canonical_action: sourceAction(tenantId, environment),
      },
    },
    {
      event_type: 'guard.signoff.requested',
      actor_id: `ep:cloud-key:${requesterKeyId}`,
      created_at: '2026-07-21T19:00:03.000Z',
      after_state: {
        signoff_id: 'so_signoff_1',
        approver_id: 'approver@example.test',
        action_hash: INNER_HASH,
        acquisition_tenant_id: tenantId,
        acquisition_environment: environment,
        acquisition_request_id: `apr_${'a'.repeat(32)}`,
        acquisition_request_digest: `sha256:${'4'.repeat(64)}`,
      },
    },
  ];
  if (approved) {
    events.push({
      event_type: 'guard.signoff.approved',
      actor_id: 'approver@example.test',
      created_at: '2026-07-21T19:05:00.000Z',
      after_state: {
        signoff_id: 'so_signoff_1',
        approver_id: 'approver@example.test',
        approved_action_hash: INNER_HASH,
        key_class: 'A',
        context,
        context_hash: `sha256:${contextHashHex(context)}`,
        webauthn: portable ? (assertion || {
          credential_id: 'credential-a',
          authenticator_data: 'YQ',
          client_data_json: 'Yg',
          signature: 'Yw',
        }) : null,
      },
    });
  }
  if (rejected) {
    const deniedContext = { ...context, decision: 'denied' };
    events.push({
      event_type: 'guard.signoff.rejected',
      actor_id: 'approver@example.test',
      created_at: '2026-07-21T19:04:00.000Z',
      after_state: {
        signoff_id: 'so_signoff_1',
        approver_id: 'approver@example.test',
        approved_action_hash: INNER_HASH,
        key_class: 'A',
        context: deniedContext,
        context_hash: `sha256:${contextHashHex(deniedContext)}`,
        webauthn: {
          credential_id: 'credential-a',
          authenticator_data: 'YQ',
          client_data_json: 'Yg',
          signature: 'Yw',
        },
      },
    });
  }
  return events;
}

describe('EP-APPROVAL-v1 terminal evidence', () => {
  it('returns an approved receipt only when Class-A proof and operator signing both exist', () => {
    const result = deriveApprovalStatus(row(), timeline(), new Date('2026-07-21T19:10:00.000Z'), {
      signer: (payload) => ({ '@version': 'EP-RECEIPT-v1', payload, signature: { value: 'signed' } }),
    });
    expect(result.status).toBe('approved');
    if (result.status !== 'approved') return;
    expect(result.receipt.payload.claim.action_hash).toBe(EXACT_HASH);
    expect(result.receipt.payload.claim.outcome).toBe('allow_with_signoff');
    expect(result.receipt.payload.claim.source_receipt_action_hash).toBe(INNER_HASH);
    expect(hashCanonicalAction(result.receipt.payload.claim.source_receipt_action)).toBe(INNER_HASH);
    expect(result.receipt.payload.claim.request_scope).toEqual({
      tenant_id: 'tenant-a',
      environment: 'production',
      request_digest: `sha256:${'4'.repeat(64)}`,
    });
    expect(result.receipt.payload.authenticated_actor).toEqual({
      type: 'cloud_key',
      key_id: 'key-a',
      subject: 'ep:cloud-key:key-a',
    });
    expect(result.receipt.payload.signoff.context.action_hash).toBe(INNER_HASH);
    expect(result.receipt.payload.approver_key_id).toBe('credential-a');
    expect(result.receipt.payload.authorization.class_a_decision_evidence.key_class).toBe('A');
  });

  it('produces a receipt the standard verifier accepts at Class-A for the exact challenged action', () => {
    const rpId = 'www.emiliaprotocol.ai';
    const origin = 'https://www.emiliaprotocol.ai';
    const context = {
      nonce: 'so_signoff_1',
      approver: 'approver@example.test',
      action_hash: INNER_HASH,
      ...WINDOW,
      decision: 'approved',
    };
    const approver = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const clientData = Buffer.from(JSON.stringify({
      type: 'webauthn.get',
      challenge: Buffer.from(contextHashHex(context), 'hex').toString('base64url'),
      origin,
    }), 'utf8');
    const authData = Buffer.concat([
      crypto.createHash('sha256').update(rpId).digest(),
      Buffer.from([0x05, 0, 0, 0, 0]),
    ]);
    const signature = crypto.sign('sha256', Buffer.concat([
      authData,
      crypto.createHash('sha256').update(clientData).digest(),
    ]), approver.privateKey).toString('base64url');
    const assertion = {
      credential_id: 'credential-a',
      authenticator_data: authData.toString('base64url'),
      client_data_json: clientData.toString('base64url'),
      signature,
    };
    const operator = crypto.generateKeyPairSync('ed25519');
    const canonicalize = (value: any): string => (value === null || typeof value !== 'object'
      ? JSON.stringify(value)
      : Array.isArray(value)
        ? `[${value.map(canonicalize).join(',')}]`
        : `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`);
    const result = deriveApprovalStatus(row(), timeline({ assertion }), new Date('2026-07-21T19:10:00.000Z'), {
      signer: (payload) => ({
        '@version': 'EP-RECEIPT-v1',
        payload,
        signature: {
          algorithm: 'Ed25519',
          value: crypto.sign(null, Buffer.from(canonicalize(payload)), operator.privateKey).toString('base64url'),
        },
      }),
    });
    expect(result.status).toBe('approved');
    if (result.status !== 'approved') return;
    const issuerKey = operator.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    expect(verifyEmiliaReceipt(result.receipt, {
      trustedKeys: [issuerKey],
      audience: 'ep:org:tenant-a:production',
      action: 'payment.release',
      actionHash: EXACT_HASH,
      requiredFields: ['action_type', 'amount_usd', 'currency', 'payment_instruction_id', 'beneficiary_account_hash'],
      caidSelector: { field: 'action_caid' },
      now: () => Date.parse('2026-07-21T19:10:00.000Z'),
    }).ok).toBe(true);
    const assuranceOptions = {
      now: () => Date.parse('2026-07-21T19:10:00.000Z'),
      approverKeys: {
        'credential-a': {
          public_key: approver.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
          key_class: 'A',
          approver_id: 'approver@example.test',
        },
      },
      rpId,
      allowedOrigins: [origin],
    };
    expect(evaluateReceiptAssurance(result.receipt, 'class_a', assuranceOptions))
      .toMatchObject({ ok: true, have: 'class_a' });

    // The same genuine approval must not support anything but that action, now.
    const forge = (change: (claim: any) => void) => {
      const receipt = structuredClone(result.receipt);
      change(receipt.payload.claim);
      return evaluateReceiptAssurance(receipt, 'class_a', assuranceOptions);
    };
    const mismatch = { ok: false, reason: 'assurance_action_mismatch' };
    expect(forge((claim) => { delete claim.source_receipt_action; })).toMatchObject(mismatch);
    expect(forge((claim) => { claim.source_receipt_action.amount = 999999; })).toMatchObject(mismatch);
    expect(forge((claim) => {
      claim.canonical_action = { ...claim.canonical_action, amount_usd: 999999 };
      claim.action_hash = approvalActionHash(claim.canonical_action);
    })).toMatchObject(mismatch);
    expect(evaluateReceiptAssurance(result.receipt, 'class_a', {
      ...assuranceOptions, now: () => Date.parse(WINDOW.expires_at),
    })).toMatchObject({ ok: false, reason: 'assurance_approval_expired' });
  });

  it('refuses to sign when the stored source action no longer hashes to the approved digest', () => {
    const events = timeline();
    events[0].after_state.canonical_action.policy_id = 'changed-after-approval';
    expect(deriveApprovalStatus(row(), events, new Date('2026-07-21T19:10:00.000Z')))
      .toEqual({ status: 'not_ready', reason: 'receipt_binding_invalid' });
  });

  it('binds rotated-resume evidence to the actual producer while retaining requester provenance', () => {
    const result = deriveApprovalStatus(
      row({ requester_key_id: 'key-a', producer_key_id: 'key-b' }),
      timeline({ requesterKeyId: 'key-b' }),
      new Date('2026-07-21T19:10:00.000Z'),
      { signer: (payload) => ({ '@version': 'EP-RECEIPT-v1', payload, signature: { value: 'signed' } }) },
    );
    expect(result.status).toBe('approved');
    if (result.status !== 'approved') return;
    expect(result.receipt.payload.authenticated_actor).toEqual({
      type: 'cloud_key',
      key_id: 'key-b',
      subject: 'ep:cloud-key:key-b',
    });
    expect(result.receipt.payload.requester_actor).toEqual({
      type: 'cloud_key',
      key_id: 'key-a',
      subject: 'ep:cloud-key:key-a',
    });
  });

  it('refuses operator-only, unsigned, ambiguous, or mismatched evidence', () => {
    const now = new Date('2026-07-21T19:10:00.000Z');
    expect(deriveApprovalStatus(row(), timeline({ portable: false }), now).status).toBe('not_ready');
    expect(deriveApprovalStatus(row(), timeline(), now, { signer: () => null }).status).toBe('not_ready');
    expect(deriveApprovalStatus(row(), timeline({ approved: true, rejected: true }), now).status).toBe('not_ready');
    expect(deriveApprovalStatus(row({ tenant_id: 'tenant-b' }), timeline(), now).status).toBe('not_ready');
    expect(deriveApprovalStatus(row({ environment: 'staging' }), timeline(), now).status).toBe('not_ready');
    expect(deriveApprovalStatus(row({ producer_key_id: 'key-b' }), timeline(), now).status).toBe('not_ready');
  });

  it('never attaches a receipt to pending, denied, or expired states', () => {
    const pending = deriveApprovalStatus(row(), timeline({ approved: false }), new Date('2026-07-21T19:10:00.000Z'));
    const denied = deriveApprovalStatus(row(), timeline({ approved: false, rejected: true }), new Date('2026-07-21T19:10:00.000Z'));
    const expired = deriveApprovalStatus(row(), timeline(), new Date('2026-07-21T20:00:00.000Z'));
    expect(pending).toEqual({ status: 'pending' });
    expect(denied).toEqual({ status: 'denied' });
    expect(expired).toEqual({ status: 'expired' });
  });

  it.each([
    ['two people', { signoff_tier: 'dual' }],
    ['a quorum', { quorum_policy: { mode: 'threshold', required: 2, approvers: [] } }],
  ])('never answers approved after one approval of a receipt that needs %s', (_label, requirement) => {
    const events = timeline();
    Object.assign(events[0].after_state, requirement);
    const signer = (payload) => ({ '@version': 'EP-RECEIPT-v1' as const, payload, signature: { value: 'signed' } });
    expect(deriveApprovalStatus(row(), events, new Date('2026-07-21T19:10:00.000Z'), { signer })).toEqual({ status: 'pending' });
    expect(deriveApprovalStatus(row(), events, new Date('2026-07-21T20:00:00.000Z'), { signer })).toEqual({ status: 'expired' });
  });

  it('is not approved by an approval that consume would refuse', () => {
    const refused = {
      satisfied: false, required: 1, counted: [], undetermined: false, registryBindings: [], authorityFacts: null,
      refusal: { status: 403, code: 'authority_invalid', detail: 'no authority' },
    };
    expect(deriveApprovalStatus(row(), timeline(), new Date('2026-07-21T19:10:00.000Z'), {
      signer: (payload) => ({ '@version': 'EP-RECEIPT-v1', payload, signature: { value: 'signed' } }),
      approval: refused,
    })).toEqual({ status: 'pending' });
  });

  it('preserves indeterminate as non-retry-safe even after the ceremony expiry', () => {
    const result = deriveApprovalStatus(row({
      status: 'indeterminate',
      reconciliation_state: 'required',
      receipt_id: null,
      signoff_id: null,
      receipt_action_hash: null,
      indeterminate_at: '2026-07-21T19:01:00.000Z',
    }), [], new Date('2026-07-22T20:00:00.000Z'));
    expect(result).toEqual({
      status: 'indeterminate',
      reconciliation: { state: 'required', retry_safe: false },
    });
  });

  it('fails closed at every malformed timeline boundary and preserves deterministic expiry', () => {
    const now = new Date('2026-07-21T19:10:00.000Z');
    expect(deriveApprovalStatus(
      row({ status: 'refused', receipt_id: null }),
      [],
      new Date('2026-07-21T21:00:00.000Z'),
    )).toEqual({ status: 'expired' });
    expect(deriveApprovalStatus(row(), null as any, now))
      .toEqual({ status: 'not_ready', reason: 'timeline_invalid' });
    expect(deriveApprovalStatus(row(), Array.from({ length: 201 }, () => ({} as any)), now))
      .toEqual({ status: 'not_ready', reason: 'timeline_invalid' });
    expect(deriveApprovalStatus(row(), [], now))
      .toEqual({ status: 'not_ready', reason: 'creation_evidence_invalid' });
    expect(deriveApprovalStatus(row({ producer_key_id: null }), timeline(), now))
      .toEqual({ status: 'not_ready', reason: 'producer_binding_unavailable' });

    const missingAction = timeline();
    delete missingAction[0].after_state.canonical_action;
    expect(deriveApprovalStatus(row(), missingAction, now))
      .toEqual({ status: 'not_ready', reason: 'receipt_binding_invalid' });

    const missingRequest = timeline().filter((event) => event.event_type !== 'guard.signoff.requested');
    expect(deriveApprovalStatus(row(), missingRequest, now))
      .toEqual({ status: 'not_ready', reason: 'signoff_request_invalid' });

    const missingDecisionTime = timeline();
    delete missingDecisionTime[2].created_at;
    expect(deriveApprovalStatus(row(), missingDecisionTime, now)).toEqual({ status: 'expired' });

    const actorFallback = timeline();
    delete actorFallback[2].after_state.approver_id;
    expect(deriveApprovalStatus(row(), actorFallback, now).status).toBe('not_ready');

    const missingCreationTime = timeline();
    delete missingCreationTime[0].created_at;
    const approved = deriveApprovalStatus(row(), missingCreationTime, now, {
      signer: (payload) => ({ '@version': 'EP-RECEIPT-v1', payload, signature: { value: 'signed' } }),
    });
    expect(approved.status).toBe('approved');
    if (approved.status === 'approved') {
      expect(approved.receipt.payload.created_at).toBe(row().created_at);
    }
  });
});
