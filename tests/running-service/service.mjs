// SPDX-License-Identifier: Apache-2.0
//
// What the scripts in this directory share. They test a running service and its
// database from the outside, over HTTP, as a customer uses it.
// deploy/airgap/test-install.sh runs them in CI. By hand:
//
//   EP_BASE=http://127.0.0.1:3000 \
//   EP_TEST_PSQL='psql -qXAt -v ON_ERROR_STOP=1 postgres://...' \
//   node tests/running-service/quick-start.mjs
//
// EP_TEST_PSQL is a command that runs the SQL on its standard input. Use a
// throwaway database only: the scripts register entities and write to it. The
// service must accept registrations (EP_ENABLE_PUBLIC_ENTITY_REGISTRATION).
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

export const BASE = process.env.EP_BASE;
if (!BASE || !process.env.EP_TEST_PSQL) {
  console.error('Set EP_BASE and EP_TEST_PSQL (see tests/running-service/service.mjs).');
  process.exit(2);
}

/** Runs SQL as the owner of the database and returns its rows as text. */
export function sql(statement) {
  return execFileSync('sh', ['-c', process.env.EP_TEST_PSQL], { input: statement, encoding: 'utf8' }).trim();
}

/** One request. Without a body it is a GET, and a text is sent as it is. */
export async function request(path, key, body) {
  const response = await fetch(`${BASE}${path}`, {
    method: body ? 'POST' : 'GET',
    headers: { 'content-type': 'application/json', ...(key && { authorization: `Bearer ${key}` }) },
    body: typeof body === 'object' ? JSON.stringify(body) : body,
  });
  return { status: response.status, body: await response.json() };
}

/** Registers an entity with a name of its own and returns its ID and API key. */
export async function register(role) {
  const id = `${role}-${randomBytes(6).toString('hex')}`;
  const { status, body } = await request('/api/entities/register', null, {
    entity_id: id, display_name: id, entity_type: 'agent', description: 'Registered by a test',
  });
  if (status !== 201) throw new Error(`could not register ${id}: ${status} ${JSON.stringify(body)}`);
  return { id, key: body.api_key };
}

/** Files three good receipts about an entity from each of so many established others. */
export function giveEvidence(entity, others = 8) {
  sql(`
    WITH others AS (
      INSERT INTO entities (entity_id, owner_id, display_name, entity_type, description)
      SELECT name, 'test', name, 'agent', 'Files receipts for a test'
        FROM (SELECT 'submitter-' || gen_random_uuid() AS name FROM generate_series(1, ${others})) AS names
      RETURNING id)
    INSERT INTO receipts (receipt_id, entity_id, submitted_by, transaction_ref, transaction_type, composite_score,
                          receipt_hash, previous_hash, agent_behavior, provenance_tier, submitter_established,
                          submitter_score)
    SELECT gen_random_uuid(), (SELECT id FROM entities WHERE entity_id = '${entity.id}'), others.id,
           gen_random_uuid(), 'purchase', 95, gen_random_uuid(), gen_random_uuid(), 'completed', 'bilateral', true, 90
      FROM others, generate_series(1, 3)`);
}

const sorted = (object) => JSON.stringify(Object.fromEntries(Object.entries(object).sort(([a], [b]) => (a < b ? -1 : 1))));
const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

/** An issuer whose key the operator has registered. */
export function registerIssuer() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const keyId = `issuer-${randomBytes(6).toString('hex')}`;
  const encoded = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  sql(`INSERT INTO authorities (key_id, public_key, role) VALUES ('${keyId}', '${encoded}', 'issuer')`);
  return {
    /** The presentation of `entity`, with the proof that openapi.yaml describes at issuer_proof. */
    presentation(handshakeId, role, entity, claims) {
      // Flat claims with canonical names, so their canonical form is the same.
      const hash = sha256(sorted(claims));
      const statement = {
        '@version': 'EP-HANDSHAKE-ISSUER-PROOF-v1', handshake_id: handshakeId, party_role: role,
        presentation_type: 'verifiable_credential', issuer_ref: keyId, actor_entity_ref: entity.id,
        disclosure_mode: 'full', presentation_hash: hash, canonical_claims_hash: hash,
      };
      const signature = sign(null, Buffer.from(`EP-HANDSHAKE-ISSUER-PROOF-v1\0${sorted(statement)}`), privateKey);
      return {
        party_role: role, presentation_type: 'verifiable_credential', claims, disclosure_mode: 'full',
        issuer_ref: keyId,
        issuer_proof: {
          profile: 'EP-HANDSHAKE-ISSUER-PROOF-v1', algorithm: 'Ed25519', key_id: keyId,
          signature: signature.toString('base64url'),
        },
      };
    },
  };
}

/** Prints one result per check. A script ends with `finish()`. */
let failures = 0;
export function check(what, ok, detail) {
  if (!ok) failures += 1;
  console.log(`  ${ok ? '✓' : '✗'} ${what}${ok ? '' : `\n      ${detail}`}`);
}
export function finish() {
  console.log(failures ? `\n✗ ${failures} failed` : '\n✓ all passed');
  process.exit(failures ? 1 : 0);
}
