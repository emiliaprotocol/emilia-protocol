// SPDX-License-Identifier: Apache-2.0
//
// A delegation chain hangs on the people who approved its root receipt. A
// receipt can verify while it also carries a signed denial, or a context nobody
// signed. Neither of those people approved, so neither can anchor a chain,
// count as the human signoff, or lend the chain their later expiry.
import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { verifyProvenanceOffline as hosted } from '../lib/provenance/chain.js';
import { verifyProvenanceOffline as published } from '../packages/verify/provenance.js';
import {
  assembleAuthorizationReceipt, buildContexts, canonicalize, collectSignoffs, generateEd25519KeyPair, policyHash,
} from '../packages/issue/index.js';

const NOW = Date.parse('2026-06-13T12:00:00.000Z');
const ISSUED_AT = '2026-06-13T11:00:00.000Z';
const ORIGIN = 'https://test.emilia';
const PERSON = 'ep:approver:person';
const SERVICE = 'ep:approver:service';
const UNSIGNED = 'ep:approver:never-signed';
const sha256 = (data: string | Buffer) => crypto.createHash('sha256').update(data).digest();

function passkey(approverKeyId: string) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return {
    pin: { public_key: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'), key_class: 'A' },
    signer: {
      approverKeyId, keyClass: 'A', signedAt: ISSUED_AT,
      signWebAuthn: (digest: Buffer) => {
        const client = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: digest.toString('base64url'), origin: ORIGIN, crossOrigin: false }));
        const auth = Buffer.concat([sha256('rp'), Buffer.from([0x05, 0, 0, 0, 1])]);
        return {
          authenticator_data: auth.toString('base64url'), client_data_json: client.toString('base64url'),
          signature: crypto.sign('sha256', Buffer.concat([auth, sha256(client)]), privateKey).toString('base64url'),
        };
      },
    },
  };
}

function software(approverKeyId: string) {
  const key = generateEd25519KeyPair();
  return {
    pin: { public_key: key.publicKeyB64u, key_class: 'B' },
    signer: {
      approverKeyId, keyClass: 'B', signedAt: ISSUED_AT,
      sign: (digest: Buffer) => crypto.sign(null, digest, key.privateKey).toString('base64url'),
    },
  };
}

/** One approval is enough. A person answers with a passkey, a service with a software key. */
async function receipt(people: Array<{ approver: string; key?: any; extra?: object }>) {
  const action = { action_type: 'payment.release', policy_id: 'pol:test', initiator: 'ep:agent:1' };
  const contexts = buildContexts({
    action, policyHash: policyHash({ policy_id: action.policy_id }), approvers: people.map((p) => p.approver),
    requiredApprovals: 1, issuedAt: ISSUED_AT, expiresAt: '2026-06-13T14:00:00.000Z',
  }).map((context: any, i: number) => ({ ...context, ...people[i].extra }));
  const signed = people.flatMap((p, i) => (p.key ? [{ ...p, context: contexts[i] }] : []));
  const log = generateEd25519KeyPair();
  return {
    receipt: assembleAuthorizationReceipt({
      receiptId: `ep:receipt:${crypto.randomBytes(8).toString('hex')}`, action, contexts,
      signoffs: await collectSignoffs(signed.map((s) => s.context), signed.map((s) => s.key.signer)),
      committedAt: '2026-06-13T11:30:00.000Z', log: { privateKey: log.privateKey, logKeyId: 'ep:log:test#1' },
    }),
    verification: {
      approver_keys: Object.fromEntries(signed.map((s) => [s.key.signer.approverKeyId, {
        ...s.key.pin, approver_id: s.approver, valid_from: '2026-01-01T00:00:00Z', valid_to: '2036-01-01T00:00:00Z',
      }])),
      log_public_key: log.publicKeyB64u, rp_id: 'rp', allowed_origins: [ORIGIN],
    },
  };
}

async function chain({ answer = 'approved' as unknown, delegator = PERSON, expiresAt = '2026-06-13T13:00:00.000Z' } = {}) {
  const root = await receipt([
    { approver: PERSON, key: passkey('ep:key:person#1'), extra: { decision: answer, expires_at: '2026-06-13T18:00:00.000Z' } },
    { approver: SERVICE, key: software('ep:key:service#1'), extra: { decision: 'approved' } },
    { approver: UNSIGNED },
  ]);
  const approval = await receipt([{ approver: PERSON, key: passkey('ep:key:person#2') }]);
  const delegate = generateEd25519KeyPair();
  const fields = {
    delegation_id: 'dlg:1', delegator, delegatee: 'ep:agent:1', scope: ['payment.release'],
    max_value_usd: 1000, expires_at: expiresAt, constraints: null,
  };
  const payload = Buffer.from(canonicalize(fields), 'utf8');
  const doc = {
    '@version': 'EP-PROVENANCE-CHAIN-v1',
    root_signoff: { receipt: root.receipt },
    delegation_chain: [{
      ...fields, sequence: 0, parent_ref: delegator,
      proof: {
        algorithm: 'Ed25519', signed_payload_b64u: payload.toString('base64url'), public_key: delegate.publicKeyB64u,
        signature_b64u: crypto.sign(null, payload, delegate.privateKey).toString('base64url'),
      },
    }],
    action_approval: { receipt: approval.receipt },
    execution: { action_hash: approval.receipt.action_hash, irreversible: true },
  };
  return [doc, {
    now: NOW, delegationKeys: { [delegator]: { public_key: delegate.publicKeyB64u } },
    rootVerification: root.verification, actionVerification: approval.verification,
  }] as const;
}

describe.each([['hosted', hosted], ['published', published as typeof hosted]])('%s provenance root approvals', (_name, verify) => {
  const failing = async (options?: Parameters<typeof chain>[0]) => {
    const { checks } = verify(...await chain(options));
    return Object.keys(checks).filter((name) => !checks[name]);
  };

  it('accepts a chain that hangs on a person who approved, by name or by key id', async () => {
    expect(await failing()).toEqual([]);
    expect(await failing({ answer: undefined })).toEqual([]);
    expect(await failing({ delegator: 'ep:key:person#1' })).toEqual([]);
  });

  it.each(['denied', 'rejected', 'later'])('hangs nothing on a person who answered %j, though the receipt itself is valid', async (answer) => {
    expect(await failing({ answer })).toEqual(['root_human_signoff', 'chain_anchored']);
    expect(await failing({ answer, delegator: 'ep:key:person#1' })).toEqual(['root_human_signoff', 'chain_anchored']);
  });

  it('hangs nothing on a context nobody signed', async () => {
    expect(await failing({ delegator: UNSIGNED })).toEqual(['chain_anchored']);
  });

  it('takes the time limit of the root from the approvals', async () => {
    const expiresAt = '2026-06-13T16:00:00.000Z';
    expect(await failing({ expiresAt })).toEqual([]);
    expect(await failing({ expiresAt, answer: 'denied', delegator: SERVICE })).toEqual(['root_human_signoff', 'scope_containment']);
  });
});
