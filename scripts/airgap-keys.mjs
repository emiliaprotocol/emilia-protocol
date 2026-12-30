// SPDX-License-Identifier: Apache-2.0
// Generated from airgap-keys.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
//
// airgap-keys.mjs — make the secrets of an air-gapped EP install.
//
// Prints every secret .env.airgap needs. It uses nothing but Node.js, so it runs
// from the bundle on the isolated host and no secret has to cross the boundary.
//
//   node scripts/airgap-keys.mjs            # all of them, for a new install
//   SUPABASE_JWT_SECRET=<secret> node scripts/airgap-keys.mjs --tokens
//                                           # only the two tokens, to renew them
import crypto from 'node:crypto';
const tokensOnly = process.argv.includes('--tokens');
if (tokensOnly && !process.env.SUPABASE_JWT_SECRET) {
    console.error('--tokens renews the tokens of an existing install: set SUPABASE_JWT_SECRET to its secret.');
    process.exit(1);
}
const randomHex = (bytes) => crypto.randomBytes(bytes).toString('hex');
const secret = process.env.SUPABASE_JWT_SECRET || randomHex(32);
// 90-day expiry (T5): a 10-year token in a leaked .env.airgap is valid for a
// decade with no rotation path. Short-lived tokens force a documented rotation
// cadence; re-run this script to mint fresh ones before expiry.
const TOKEN_DAYS = 90;
/** The JWT PostgREST expects for a database role: HS256 with the shared secret. */
function token(role) {
    const issuedAt = Math.floor(Date.now() / 1000);
    const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const signed = [
        encode({ alg: 'HS256', typ: 'JWT' }),
        encode({ role, iss: 'supabase', iat: issuedAt, exp: issuedAt + TOKEN_DAYS * 86_400 }),
    ].join('.');
    return `${signed}.${crypto.createHmac('sha256', secret).update(signed).digest('base64url')}`;
}
const tokens = [
    `SUPABASE_SERVICE_ROLE_KEY=${token('service_role')}`,
    `SUPABASE_ANON_KEY=${token('anon')}`,
];
console.log((tokensOnly ? tokens : [
    `POSTGRES_PASSWORD=${randomHex(24)}`,
    `POSTGREST_DB_PASSWORD=${randomHex(24)}`,
    `SUPABASE_JWT_SECRET=${secret}`,
    ...tokens,
    `EP_COMMIT_SIGNING_KEY=${crypto.randomBytes(32).toString('base64')}`,
    `EP_SECRET_KEY=${randomHex(32)}`,
    `EP_AGENT_RECORD_CREATION_CAPABILITY=earc1_${randomHex(32)}`,
    `CRON_SECRET=${randomHex(24)}`,
]).join('\n'));
console.error(`The two tokens expire after ${TOKEN_DAYS} days. README.md, "Later", says how to renew them.`);
if (!tokensOnly) {
    console.error('Keep EP_COMMIT_SIGNING_KEY for as long as anyone verifies what this install has signed.');
    console.error('Keep EP_SECRET_KEY: what the install has sealed cannot be read without it.');
}
