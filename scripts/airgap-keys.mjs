// SPDX-License-Identifier: Apache-2.0
// Generated from airgap-keys.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
//
// airgap-keys.mjs — mint the self-host secrets for an air-gapped EP deployment.
//
// Generates every secret .env.airgap needs: two database passwords, a JWT secret
// with the service_role + anon JWTs PostgREST expects (HS256, signed with that
// secret), the commit signing key, and the Agent Record creation capability. Run
// on a CONNECTED machine; paste the output into .env.airgap on the isolated host.
//
//   node scripts/airgap-keys.mjs            # all fresh
//   SUPABASE_JWT_SECRET=<hex> node scripts/airgap-keys.mjs --tokens
//                                           # only new JWTs, for rotation
import crypto from 'node:crypto';
import * as jose from 'jose';
const tokensOnly = process.argv.includes('--tokens');
if (tokensOnly && !process.env.SUPABASE_JWT_SECRET) {
    console.error('--tokens renews the JWTs of an existing install: set SUPABASE_JWT_SECRET to its secret.');
    process.exit(1);
}
const randomHex = (bytes) => crypto.randomBytes(bytes).toString('hex');
const secret = process.env.SUPABASE_JWT_SECRET || randomHex(32);
const key = new TextEncoder().encode(secret);
// 90-day expiry (T5): a 10-year token in a leaked .env.airgap is valid for a
// decade with no rotation path. Short-lived tokens force a documented rotation
// cadence; re-run this script to mint fresh ones before expiry.
const TOKEN_TTL = '90d';
async function sign(role) {
    return new jose.SignJWT({ role })
        .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
        .setIssuedAt()
        .setIssuer('supabase')
        .setExpirationTime(TOKEN_TTL)
        .sign(key);
}
const serviceRole = await sign('service_role');
const anon = await sign('anon');
console.log('# Paste into .env.airgap (air-gap secrets):');
if (!tokensOnly) {
    console.log(`POSTGRES_PASSWORD=${randomHex(24)}`);
    console.log(`POSTGREST_DB_PASSWORD=${randomHex(24)}`);
}
console.log(`SUPABASE_JWT_SECRET=${secret}`);
console.log(`SUPABASE_SERVICE_ROLE_KEY=${serviceRole}`);
console.log(`SUPABASE_ANON_KEY=${anon}`);
if (!tokensOnly) {
    console.log(`EP_COMMIT_SIGNING_KEY=${crypto.randomBytes(32).toString('base64')}`);
    console.log(`EP_AGENT_RECORD_CREATION_CAPABILITY=earc1_${randomHex(32)}`);
}
console.error(`\nThe service_role and anon JWTs expire after ${TOKEN_TTL}. Before that, renew them with`);
console.error('  SUPABASE_JWT_SECRET=<the secret above> node scripts/airgap-keys.mjs --tokens');
if (!tokensOnly) {
    console.error('Keep EP_COMMIT_SIGNING_KEY for as long as anyone verifies what this install has signed.');
}
console.error('Keep .env.airgap off shared/backup media.');
