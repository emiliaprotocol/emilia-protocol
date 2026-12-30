// SPDX-License-Identifier: Apache-2.0
//
// Takes a Release Lock from its invitations to the released payment. The
// application's own service, with real passkey signatures, calls the real
// database functions. Only the outside providers are stand-ins.
import crypto from 'node:crypto';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { buildReleaseLockActionCheck } from '../lib/release-lock/action-check.js';
import { createReleaseLockAdapterBoundary } from '../lib/release-lock/adapters.js';
import {
  authorityAssertionBytes, bytesDigest, canonicalDigest, createReleaseLockCrypto,
} from '../lib/release-lock/crypto.js';
import { createReleaseLockService } from '../lib/release-lock/service.js';
import { createMigratedDatabase, migration, type MigratedDatabase } from './helpers/migrated-database';
import { createSoftAuthenticator } from './helpers/soft-webauthn-authenticator';

const REPAIR = migration('20261230090000');
const REPAIRED = [
  'release_lock_acceptance_digest', 'release_lock_activate_invitations', 'release_lock_claim_effect_binding',
];

const ORGANIZATION = '@org:test';
const PARTIES = {
  contractor: { id: 'contractor:acme', email: 'builder@example.com' },
  customer: { id: 'customer:project', email: 'customer@example.com' },
};
type Role = keyof typeof PARTIES;
const ROLES = Object.keys(PARTIES) as Role[];
const RP = { rpID: 'example.com', origin: 'https://example.com', rpName: 'Example' };
const AMOUNT = { amount: '1250.00', currency: 'USD' };
const CUSTODIAN = { provider: 'escrow_com', environment: 'sandbox' };
const inHours = (hours: number): string => new Date(Date.now() + hours * 3_600_000).toISOString();

const directory = crypto.generateKeyPairSync('ed25519');
const suiteKeys = createReleaseLockCrypto({
  tokenKey: crypto.randomBytes(32),
  contactKey: crypto.randomBytes(32),
  authorityKeys: {
    directory: {
      key: {
        algorithm: 'Ed25519',
        public_key: directory.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
      },
    },
  },
});

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
let database: MigratedDatabase;

/** What supabase-js does for the service: one function call as service_role. */
async function rpc(name: string, args: Record<string, unknown>): Promise<{ data?: any; error?: unknown }> {
  const names = Object.keys(args);
  const values = Object.values(args)
    .map((value) => (value !== null && typeof value === 'object' ? JSON.stringify(value) : value));
  await database.client.query('SET ROLE service_role');
  try {
    const { rows } = await database.client.query(
      `SELECT public.${name}(${names.map((key, index) => `${key} => $${index + 1}`).join(', ')}) AS data`,
      values,
    );
    return { data: rows[0].data };
  } catch (error) {
    return { error };
  } finally {
    await database.client.query('RESET ROLE');
  }
}

function party(role: Role) {
  const { id, email } = PARTIES[role];
  const verification = {
    provider: 'mail', reference: `mail_${role}`, verified_at: inHours(-1), expires_at: inHours(720),
  };
  const assertion = {
    '@version': 'EP-RELEASE-LOCK-AUTHORITY-ASSERTION-v1',
    algorithm: 'Ed25519',
    provider: 'directory',
    key_id: 'key',
    reference: `authority_${role}`,
    role,
    party_id: id,
    subject_digest: canonicalDigest({ provider: 'directory', subject: role }),
    contact_binding_digest: suiteKeys.contactDigest('email', email),
    verified_at: verification.verified_at,
    expires_at: verification.expires_at,
  };
  return {
    party_id: id,
    display_name: role,
    contact: {
      channel: 'email',
      identifier: email,
      verification: {
        ...verification,
        proof: suiteKeys.contactProofDigest({
          '@version': 'EP-RELEASE-LOCK-CONTACT-PROOF-v1',
          role, party_id: id, channel: 'email', identifier: email, ...verification,
        }),
      },
    },
    authority: {
      assertion,
      signature: crypto.sign(null, authorityAssertionBytes(assertion), directory.privateKey).toString('base64url'),
    },
  };
}

const signed = (reference: string) => ({
  provider: 'esign', reference, verification: { status: 'SIGNED' },
});

const changeOrder = () => ({
  organization_id: ORGANIZATION,
  change_order: {
    document: {
      ...signed('change-order'),
      verification: { status: 'SIGNED', participant_sets: ROLES },
    },
    scope: { add: ['north stair landing'] },
    price_delta: AMOUNT.amount,
    currency: AMOUNT.currency,
    progress_schedule_effect: { calendar_days_added: 3 },
    expires_at: inHours(96),
  },
  lock_expires_at: inHours(456),
  invitation_expires_at: inHours(48),
  contractor_party: party('contractor'),
  customer_party: party('customer'),
});

const draw = () => ({
  organization_id: ORGANIZATION,
  expected_version: 1,
  draw: {
    draw_id: 'draw',
    ...AMOUNT,
    payees: [{ party_id: PARTIES.contractor.id, destination_id: 'account', amount: AMOUNT.amount }],
    milestone: { id: 'milestone', label: 'North stair landing complete' },
    completion_evidence: signed('completion'),
    lien_waivers: [{ payee_party_id: PARTIES.contractor.id, document: signed('waiver') }],
    draw_documents: [signed('draw-packet')],
    custodian: {
      ...CUSTODIAN, transaction_id: 'transaction', milestone_id: 'custodian-milestone', instruction: 'release_milestone',
    },
    expires_at: inHours(336),
  },
});

/** The people and providers around one lock. */
function world() {
  const tokens: Partial<Record<Role, string>> = {};
  const releases: any[] = [];
  const claims: Array<{ data?: any; error?: unknown }> = [];
  let answers: unknown;

  const adapters = createReleaseLockAdapterBoundary({
    resolveInvitationAdapter: ({ channel }: any) => ({
      kind: 'verified_contact_delivery',
      channel,
      deliver: async ({ role, token, lockId }: any) => {
        tokens[role as Role] = token;
        return { kind: 'delivered', channel, role, lock_id: lockId, provider: 'mail', reference: `sent_${role}` };
      },
    }),
    resolveDocumentAdapter: ({ provider, reference }: any) => ({
      kind: 'external_esign_adapter',
      provider,
      fetchFinalEvidence: async () => {
        const bytes = new Uint8Array(Buffer.from(reference));
        return {
          kind: 'evidence_ready',
          provider,
          document_bytes: bytes,
          evidence: {
            '@version': 'EP-EXTERNAL-DOCUMENT-EVIDENCE-v1',
            provider,
            retrieval_method: 'provider_api',
            api_origin: 'https://esign.example.com',
            agreement_id: reference,
            agreement_status: 'SIGNED',
            agreement_version: '1',
            agreement_events_digest: bytesDigest(bytes),
            participant_sets: ROLES.map((role) => ({
              set_id: role, members: [{ email: PARTIES[role].email, party_id: PARTIES[role].id, role }],
            })),
            document: { sha256: bytesDigest(bytes), byte_length: bytes.byteLength, media_type: 'application/pdf' },
            observed_at: inHours(0),
          },
        };
      },
    }),
    resolveCustodianAdapter: () => ({
      kind: 'external_custodian',
      ...CUSTODIAN,
      reconcileTransaction: async ({ transactionId }: any) => ({
        kind: 'reconciled',
        ...CUSTODIAN,
        operation: 'reconcile_transaction',
        transaction_id: transactionId,
        transaction: {
          currency: AMOUNT.currency,
          milestones: [{
            provider_item_id: 'custodian-milestone',
            status: { accepted: false },
            schedules: [{ beneficiary_customer: 'account', amount: AMOUNT.amount }],
          }],
        },
      }),
      releaseMilestone: async (request: any) => {
        releases.push(request);
        return {
          kind: 'released',
          ...CUSTODIAN,
          operation: 'release_milestone',
          effect_reference: request.effectReference,
          transaction_id: request.transactionId,
          milestone_id: request.milestoneId,
          provider_phase: 'disbursed',
        };
      },
    }),
  } as any);

  const service = createReleaseLockService({
    adapters,
    cryptoSuite: suiteKeys,
    rpConfigProvider: () => RP,
    actionCheckBuilder: (input: any) => {
      const check = buildReleaseLockActionCheck(input);
      answers = check.expectedAnswers;
      return check;
    },
    rpc: async (name: string, args: any) => {
      if (name === 'release_lock_claim_effect_binding') {
        // Someone else's account, and a payee with a field the draw lacks.
        for (const change of [{ destination_id: 'other-account' }, { note: 'added' }]) {
          const [payee] = args.p_effect_contract.payees;
          const contract = { ...args.p_effect_contract, payees: [{ ...payee, ...change }] };
          claims.push(await rpc(name, {
            ...args, p_effect_contract: contract, p_effect_contract_digest: canonicalDigest(contract),
          }));
        }
        claims.push(await rpc(name, args));
        return claims.at(-1);
      }
      return rpc(name, args);
    },
  });

  return { service, tokens, releases, claims, answers: () => answers };
}

async function attributes(): Promise<unknown[]> {
  const { rows } = await database.client.query(
    `SELECT proname, proowner, proacl::text, prosecdef, provolatile, proconfig, pg_get_function_arguments(oid)
       FROM pg_catalog.pg_proc WHERE proname = ANY ($1) ORDER BY proname`,
    [REPAIRED],
  );
  expect(rows).toHaveLength(REPAIRED.length);
  return rows;
}

const create = (service: any, input = changeOrder()) => service.createLock({
  organizationId: ORGANIZATION, contractorEntityId: PARTIES.contractor.id, input,
});

suite('a Release Lock in the database', () => {
  beforeAll(async () => {
    database = await createMigratedDatabase('20261230090000');
  });

  afterAll(() => database?.drop());

  it('could not send its invitations before the repair', async () => {
    await expect(create(world().service)).rejects.toMatchObject({ status: 503, cause: { code: '42883' } });
  });

  describe('after the repair', () => {
    let before: unknown;

    beforeAll(async () => {
      before = await attributes();
      await database.client.query(REPAIR);
    });

    it('keeps the owner, grants and settings of the repaired functions', async () => {
      expect(await attributes()).toEqual(before);
    });

    it('goes from the invitations to the released payment', async () => {
      const { service, tokens, releases, claims, answers } = world();
      const { lock_id: lockId, co_action_hash: actionHash, invitation_state: invitations } = await create(service);
      expect(invitations).toBe('active');

      const participants: Array<{ session: string; passkey: ReturnType<typeof createSoftAuthenticator> }> = [];
      for (const role of ROLES) {
        const { rawSessionToken: session } = await service.exchangeInvitation({
          token: tokens[role], lock_id: lockId, role,
        });
        const passkey = createSoftAuthenticator();
        const { challenge_id, options } = await service.beginRegistration({ rawSessionToken: session, lockId });
        await service.completeRegistration({
          rawSessionToken: session,
          lockId,
          input: {
            challenge_id,
            attestation: passkey.register({ challenge: options.challenge, origin: RP.origin, rpId: RP.rpID }),
          },
        });
        participants.push({ session, passkey });
      }

      let counter = 0;
      const approve = async (round: string) => {
        counter += 1;
        let result;
        for (const { session, passkey } of participants) {
          const { challenge_id, options } = await service.actionCheckOptions({ rawSessionToken: session, lockId, round });
          result = await service.approve({
            rawSessionToken: session,
            lockId,
            round,
            input: {
              challenge_id,
              answers: answers(),
              assertion: passkey.assert({
                challenge: options.challenge, origin: RP.origin, rpId: RP.rpID, counter,
              }),
            },
          });
        }
        return result;
      };

      const accepted = await approve('CO_ACCEPTED');
      const { rows: [{ members }] } = await database.client.query(
        `SELECT string_agg(role || ':' || resolution_digest, '|' ORDER BY role) AS members
           FROM release_lock_decisions WHERE lock_id = $1`,
        [lockId],
      );
      expect(accepted).toMatchObject({
        quorum_complete: true,
        payment_authorized: false,
        acceptance_digest: bytesDigest(Buffer.from(
          ['EP-RELEASE-LOCK-ROUND-ACCEPTANCE-v1', lockId, 1, 'CO_ACCEPTED', actionHash, members].join('\x1f'),
        )),
      });
      expect(releases).toEqual([]);

      await service.stageDraw({
        organizationId: ORGANIZATION, contractorEntityId: PARTIES.contractor.id, lockId, input: draw(),
      });
      expect(await approve('DRAW_RELEASE')).toMatchObject({
        quorum_complete: true, effect: { status: 'applied', retryable: false },
      });
      expect(claims).toEqual([
        { data: { claimed: false } },
        { data: { claimed: false } },
        { data: expect.objectContaining({ claimed: true }) },
      ]);
      expect(releases).toEqual([expect.objectContaining({ ...AMOUNT, payees: draw().draw.payees })]);
      expect(await service.evidence({ organizationId: ORGANIZATION, lockId })).toMatchObject({
        evidence: { lock: { status: 'effect_applied' } },
      });
    });

    it('can be amended, but not extended', async () => {
      const { service } = world();
      const { invitation_expires_at: _invitations, ...input } = changeOrder();
      const { lock_id: lockId } = await create(service, { ...input, invitation_expires_at: _invitations });
      const amend = (change: object) => service.amendLock({
        organizationId: ORGANIZATION,
        contractorEntityId: PARTIES.contractor.id,
        lockId,
        expectedVersion: 1,
        input: { ...input, change_order: { ...input.change_order, scope: { add: ['south stair'] } }, ...change },
      });

      await expect(amend({ lock_expires_at: inHours(400) })).rejects.toMatchObject({ code: 'lock_expiry_immutable' });
      expect(await amend({})).toMatchObject({ version: 2, status: 'co_pending' });
    });
  });
});
