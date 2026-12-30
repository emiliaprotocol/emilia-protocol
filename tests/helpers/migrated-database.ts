// SPDX-License-Identifier: Apache-2.0
//
// A PostgreSQL database built like deploy/airgap/install.sh builds one: the
// platform setup, then every migration except the hosted-only ones. For the
// suites that CI's integration-postgres job runs against a plain PostgreSQL.
import { randomBytes } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';

import pg from 'pg';

const ROOT = new URL('../../', import.meta.url);
const read = (path: string): string => readFileSync(new URL(path, ROOT), 'utf8');

const HOSTED_ONLY = new Set(
  read('deploy/airgap/skip-migrations.txt').split('\n').filter((line) => line && !line.startsWith('#')),
);
export const MIGRATIONS = readdirSync(new URL('supabase/migrations/', ROOT))
  .filter((file) => file.endsWith('.sql') && !HOSTED_ONLY.has(file))
  .sort();

/** The SQL of one migration, by its version. */
export function migration(version: string): string {
  const file = MIGRATIONS.find((name) => name.startsWith(`${version}_`));
  if (!file) throw new Error(`no migration ${version}`);
  // A plain PostgreSQL has no pgvector. Only semantic search needs it, so its
  // two columns become arrays and lose their indexes.
  return read(`supabase/migrations/${file}`)
    .replace(/^create extension if not exists vector.*$/m, '')
    .replace(/^create index \w+ on \w+\s+using ivfflat .*$/gm, '')
    .replaceAll('extensions.vector(1536)', 'real[]');
}

const server = {
  host: process.env.PGHOST ?? 'localhost',
  port: Number.parseInt(process.env.PGPORT ?? '5433', 10),
  user: process.env.PGUSER ?? 'ep_test',
  password: process.env.PGPASSWORD ?? 'ep_test',
};

async function onServer<T>(work: (client: pg.Client) => Promise<T>): Promise<T> {
  const client = new pg.Client({ ...server, database: process.env.PGDATABASE ?? 'ep_test' });
  await client.connect();
  try {
    return await work(client);
  } finally {
    await client.end();
  }
}

async function roleNames(client: pg.Client): Promise<string[]> {
  return (await client.query('SELECT rolname FROM pg_catalog.pg_roles')).rows.map((row) => row.rolname);
}

export interface MigratedDatabase {
  client: pg.Client;
  /** Removes the database and the roles that came with it. */
  drop(): Promise<void>;
}

/** Applies every migration older than `before`. */
export async function createMigratedDatabase(before: string): Promise<MigratedDatabase> {
  const name = `ep_migrated_${randomBytes(6).toString('hex')}_test`;
  // Roles belong to the server. An earlier suite can have left service_role
  // without BYPASSRLS, which hosted Supabase and platform.sql give it. An update
  // that row-level security hides then changes nothing and reports no error.
  const { existingRoles, limited } = await onServer(async (admin) => {
    const roles = await roleNames(admin);
    const { rowCount } = await admin.query(
      "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'service_role' AND NOT rolbypassrls");
    await admin.query(`CREATE DATABASE ${name} TEMPLATE template0`);
    return { existingRoles: roles, limited: rowCount === 1 };
  });
  let client = new pg.Client({ ...server, database: name });

  const drop = async (): Promise<void> => {
    await client.end();
    await onServer(async (admin) => {
      await admin.query(`DROP DATABASE IF EXISTS ${name}`);
      const added = (await roleNames(admin)).filter((role) => !existingRoles.includes(role));
      if (added.length) await admin.query(`DROP ROLE ${added.map((role) => `"${role}"`).join(', ')}`);
      if (limited) await admin.query('ALTER ROLE service_role NOBYPASSRLS');
    });
  };

  try {
    await client.connect();
    await client.query(read('deploy/airgap/sql/platform.sql'));
    if (limited) await client.query('ALTER ROLE service_role BYPASSRLS');
    await client.query(read('supabase/roles.sql'));
    // platform.sql sets the search path of new connections.
    await client.end();
    client = new pg.Client({ ...server, database: name });
    await client.connect();
    for (const file of MIGRATIONS) {
      const version = file.split('_')[0];
      if (version >= before) continue;
      try {
        await client.query(migration(version));
        await client.query('RESET ROLE');
      } catch (error) {
        throw new Error(`${file}: ${(error as Error).message}`, { cause: error });
      }
    }
  } catch (error) {
    await drop();
    throw error;
  }
  return { client, drop };
}
