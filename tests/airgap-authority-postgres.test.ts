// SPDX-License-Identifier: Apache-2.0
//
// deploy/airgap/authority.sh on a database built like an air-gapped install. A
// stand-in for `docker compose exec db psql` hands its arguments to psql.
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createMigratedDatabase, type MigratedDatabase } from './helpers/migrated-database';

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

let database: MigratedDatabase;
let bundle: string;

/** An agent as registration leaves it: an organization of its own, and one key. */
async function register(name: string): Promise<string> {
  const key = `ep_live_${randomBytes(32).toString('hex')}`;
  const { rows } = await database.client.query(
    `INSERT INTO public.entities (entity_id, organization_id, owner_id, display_name, entity_type, description)
     VALUES ($1, $2, $3, $1, 'agent', 'test') RETURNING id`,
    [name, `@org:${name}`, `ep_owner_${name}`]);
  await database.client.query(
    'INSERT INTO public.api_keys (entity_id, key_hash, key_prefix, label) VALUES ($1, $2, $3, $4)',
    [rows[0].id, sha256(key), key.slice(0, 16), 'Default key']);
  return key;
}

function authority(...args: string[]) {
  return spawnSync('bash', [join(bundle, 'authority.sh'), ...args], {
    encoding: 'utf8',
    env: { ...process.env, PATH: `${bundle}${delimiter}${process.env.PATH}` },
  });
}

/** What the application learns from an API key. */
async function presented(key: string) {
  const { rows } = await database.client.query('SELECT public.resolve_authenticated_actor($1) AS actor', [sha256(key)]);
  return rows[0].actor;
}

const passkey = (organization: string, person: string) => database.client.query(
  `INSERT INTO public.approver_credentials (organization_id, approver_id, credential_id, public_key_cose, public_key_spki)
   VALUES ($1, $2, $3, 'cose', 'spki')`,
  [organization, person, randomBytes(16).toString('hex')]);

suite('authority.sh on the database of an air-gapped install', () => {
  beforeAll(async () => {
    database = await createMigratedDatabase('99999999999999');
    const { rows } = await database.client.query('SELECT current_database() AS name');
    bundle = mkdtempSync(join(tmpdir(), 'ep-airgap-authority-'));
    copyFileSync(new URL('../deploy/airgap/authority.sh', import.meta.url), join(bundle, 'authority.sh'));
    writeFileSync(join(bundle, '.env.airgap'), [
      `POSTGRES_USER=${process.env.PGUSER ?? 'ep_test'}`,
      `POSTGRES_DB=${rows[0].name}`,
      `export PGHOST=${process.env.PGHOST ?? 'localhost'} PGPORT=${process.env.PGPORT ?? '5433'}`,
      `export PGPASSWORD='${process.env.PGPASSWORD ?? 'ep_test'}'`,
    ].join('\n'));
    writeFileSync(join(bundle, 'docker'), '#!/bin/sh\nwhile [ "$1" != psql ]; do shift; done\nshift\nexec psql "$@"\n');
    chmodSync(join(bundle, 'docker'), 0o755);
  }, 180_000);

  afterAll(async () => {
    if (bundle) rmSync(bundle, { recursive: true, force: true });
    await database?.drop();
  });

  it('agent-key ends the keys of an agent and prints a new one', async () => {
    const leaked = await register('payments-agent');
    const bystander = await register('other-agent');
    expect((await presented(leaked)).entity.entity_id).toBe('payments-agent');

    const run = authority('agent-key', 'payments-agent');
    expect(run.status, run.stderr).toBe(0);
    const key = run.stdout.trim();
    expect(key).toMatch(/^ep_live_[0-9a-f]{64}$/);
    expect(await presented(leaked)).toMatchObject({ error: 'auth_failed', reason: 'key_revoked' });
    // What a key from registration may do, and no more.
    expect(await presented(key)).toMatchObject({ entity: { entity_id: 'payments-agent' }, permissions: ['read', 'write'] });
    expect((await presented(bystander)).entity.entity_id).toBe('other-agent');
    expect(authority('agent-key', 'nobody-here').stderr).toContain('no agent is registered as nobody-here');
  });

  it('end names the other agents that still hold the person', async () => {
    await register('first-agent');
    await register('second-agent');
    await register('third-agent');
    await passkey('@org:first-agent', 'jane.chen');
    await passkey('@org:second-agent', 'jane.chen');
    const until = ['--actions', 'vendor_bank_account_change', '--until', '2999-12-31'];
    expect(authority('approver', 'third-agent', 'jane.chen', ...until).status).toBe(0);

    const first = authority('end', 'first-agent', 'jane.chen');
    expect(first.status, first.stderr).toBe(0);
    expect(first.stdout).toContain('Passkeys ended: 1');
    expect(first.stdout).toContain('./authority.sh end second-agent jane.chen');
    expect(first.stdout).toContain('./authority.sh end third-agent jane.chen');
    expect(first.stdout).not.toContain('end first-agent');

    // Nothing left here is still no reason to keep quiet about the others.
    const again = authority('end', 'first-agent', 'jane.chen');
    expect(again.status).toBe(1);
    expect(again.stdout).toContain('./authority.sh end second-agent jane.chen');

    expect(authority('end', 'second-agent', 'jane.chen').stdout).toContain('end third-agent jane.chen');
    const last = authority('end', 'third-agent', 'jane.chen');
    expect(last.status, last.stderr).toBe(0);
    expect(last.stdout).not.toContain('authority.sh end');
  });
});
