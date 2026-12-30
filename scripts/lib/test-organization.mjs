// SPDX-License-Identifier: Apache-2.0
// Generated from test-organization.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
//
// Setup for the opt-in approval tools: realdevice-setup and the two WebAuthn
// journeys in e2e/. Above all a throwaway organization, because the service
// needs all of this before one receipt can be approved and used:
//
//   - one organization for everybody. Public registration gives each entity an
//     organization of its own, so two registered entities never share one;
//   - a key that may enroll passkeys, separate from the agent's key;
//   - an active authority for the agent, or no receipt is created, and for each
//     approver, or the approved receipt cannot be consumed.
//
// The service role can read authorities but never write them, so this connects
// as the database owner. Use a database that may hold test data, never
// production.
import crypto from 'node:crypto';
import pg from 'pg';
async function addKey(client, organizationId, entityId, permissions) {
    const key = `ep_live_${crypto.randomBytes(32).toString('hex')}`;
    const { rows } = await client.query(`INSERT INTO public.entities (entity_id, organization_id, owner_id, display_name, entity_type, description)
     VALUES ($1, $2, $3, $1, 'agent', 'Throwaway entity for the approval tools')
     RETURNING id`, [entityId, organizationId, `ep_owner_${crypto.randomUUID()}`]);
    await client.query(`INSERT INTO public.api_keys (entity_id, key_hash, key_prefix, label, permissions)
     VALUES ($1, $2, $3, 'Throwaway test key', $4)`, [rows[0].id, crypto.createHash('sha256').update(key).digest('hex'), key.slice(0, 16), JSON.stringify(permissions)]);
    return key;
}
async function addAuthority(client, organizationId, subjectType, subject, role, assuranceClass) {
    // Starts in the past so that a small difference between the database's clock
    // and the server's does not matter. Ends with the receipt it is for.
    await client.query(`INSERT INTO public.authorities (key_id, public_key, algorithm, role, valid_from, valid_to,
       organization_id, subject_type, subject_ref, assurance_class, action_scopes, max_amount_usd)
     VALUES ($1, 'none', 'none', $2, now() - interval '5 minutes', now() + interval '24 hours',
       $3, $4, $5, $6, ARRAY['large_payment_release'], 100000)`, [`test:${crypto.randomUUID()}`, role, organizationId, subjectType, subject, assuranceClass]);
}
/**
 * The dev server builds a page or API route when it is first asked for, and then
 * reloads every page that is open. That undoes a half-finished approval, so have
 * everything built before a page is opened. No such receipt or signoff exists,
 * and these requests do not count against the server's write limit.
 */
export async function buildRoutes(base) {
    const receipt = `/api/v1/trust-receipts/tr_${'0'.repeat(32)}`;
    const signoff = `sig_${'0'.repeat(32)}`;
    await Promise.all([
        '/approvers/enroll',
        '/api/v1/approvers/webauthn/register-options',
        '/api/v1/approvers/webauthn/register-verify',
        '/api/v1/trust-receipts',
        receipt,
        `${receipt}/consume`,
        '/api/v1/signoffs/request',
        `/signoff/${signoff}`,
        `/api/v1/signoffs/${signoff}/webauthn-options`,
        `/api/v1/signoffs/${signoff}/approve-webauthn`,
    ].map(async (path) => (await fetch(`${base}${path}`)).arrayBuffer()));
}
/**
 * The dev server must use this same database. With any other it does not know
 * the keys returned here and answers 401.
 */
export async function createTestOrganization(name, approvers) {
    const connectionString = process.env.EP_TEST_DATABASE_URL;
    if (!connectionString) {
        throw new Error('Set EP_TEST_DATABASE_URL to the owner connection of a test database, never production. '
            + '`supabase status -o env` prints the local one as DB_URL.');
    }
    const organizationId = `org-${name}`;
    const agentId = `${name}-agent`;
    const client = new pg.Client({ connectionString });
    await client.connect();
    try {
        await client.query('BEGIN');
        const agentKey = await addKey(client, organizationId, agentId, ['read', 'write']);
        const enrollerKey = await addKey(client, organizationId, `${name}-enroller`, ['approver.enroll']);
        await addAuthority(client, organizationId, 'agent', agentId, 'initiating_agent', 'C');
        for (const { approver, role } of approvers) {
            await addAuthority(client, organizationId, 'human_approver', approver, role, 'A');
        }
        await client.query('COMMIT');
        return { organizationId, agentKey, enrollerKey };
    }
    finally {
        await client.end(); // Without the COMMIT above, this discards everything.
    }
}
