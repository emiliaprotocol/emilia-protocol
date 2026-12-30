// SPDX-License-Identifier: Apache-2.0
//
// deploy/airgap/sql/rate-limit.sql on a real PostgreSQL: the limit holds under
// concurrency, survives a reinstall, and only the application may use it.
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const LIMITER = readFileSync(new URL('../deploy/airgap/sql/rate-limit.sql', import.meta.url), 'utf8');
const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
const DATABASE = `ep_airgap_limiter_${randomBytes(6).toString('hex')}_test`;
const API_ROLES = ['anon', 'authenticated', 'service_role'] as const;
const server = {
  host: process.env.PGHOST ?? 'localhost',
  port: Number.parseInt(process.env.PGPORT ?? '5433', 10),
  user: process.env.PGUSER ?? 'ep_test',
  password: process.env.PGPASSWORD ?? 'ep_test',
};
type Decision = { allowed: boolean; remaining: number; reset: number };

let admin: pg.Client;
let pool: pg.Pool;
let createdRoles: string[] = [];

/** One request, on a connection of its own, with the application's role. */
async function take(
  bucket: string,
  windowSeconds: number,
  max: number,
  role: (typeof API_ROLES)[number] = 'service_role',
): Promise<Decision> {
  const client = await pool.connect();
  try {
    await client.query(`SET ROLE ${role}`);
    const result = await client.query(
      'SELECT public.take_rate_limit($1, $2, $3) AS decision',
      [bucket, windowSeconds, max],
    );
    return result.rows[0].decision;
  } finally {
    await client.query('RESET ROLE').catch(() => undefined);
    client.release();
  }
}

/** Moves everything a bucket has counted into the past. */
async function age(bucket: string, seconds: number): Promise<void> {
  await pool.query(
    `UPDATE rate_limit_private.buckets
        SET hits = ARRAY(SELECT hit - make_interval(secs => $2) FROM unnest(hits) AS hit),
            expires_at = expires_at - make_interval(secs => $2)
      WHERE bucket = $1`,
    [bucket, seconds],
  );
}

suite('the air-gapped rate limiter on PostgreSQL', () => {
  beforeAll(async () => {
    admin = new pg.Client({ ...server, database: process.env.PGDATABASE ?? 'ep_test' });
    await admin.connect();
    const present = await admin.query('SELECT rolname FROM pg_roles WHERE rolname = ANY($1)', [API_ROLES]);
    createdRoles = API_ROLES.filter((role) => !present.rows.some(({ rolname }) => rolname === role));
    for (const role of createdRoles) await admin.query(`CREATE ROLE ${role} NOLOGIN`);
    await admin.query(`CREATE DATABASE ${DATABASE} TEMPLATE template0`);
    pool = new pg.Pool({ ...server, database: DATABASE, max: 20 });
    await pool.query('GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role');
    await pool.query(LIMITER);
  });

  afterAll(async () => {
    await pool?.end();
    await admin?.query(`DROP DATABASE IF EXISTS ${DATABASE}`);
    for (const role of createdRoles) await admin?.query(`DROP ROLE IF EXISTS ${role}`);
    await admin?.end();
  });

  it('admits up to the limit and then says when to come back', async () => {
    expect(await take('count', 60, 2)).toEqual({ allowed: true, remaining: 1, reset: 60 });
    expect(await take('count', 60, 2)).toEqual({ allowed: true, remaining: 0, reset: 60 });
    await age('count', 20);

    const refused = await take('count', 60, 2);
    expect(refused).toMatchObject({ allowed: false, remaining: 0 });
    expect(refused.reset).toBeGreaterThanOrEqual(39);
    expect(refused.reset).toBeLessThanOrEqual(40);
    expect(await take('another client', 60, 2)).toMatchObject({ allowed: true });
  });

  it('does not let concurrent requests overrun the limit', async () => {
    const decisions = await Promise.all(Array.from({ length: 60 }, () => take('burst', 60, 25)));

    const admitted = decisions.filter(({ allowed }) => allowed);
    expect(admitted).toHaveLength(25);
    // Each admitted request saw a different count.
    expect(admitted.map(({ remaining }) => remaining).sort((a, b) => a - b))
      .toEqual(Array.from({ length: 25 }, (_, index) => index));
  });

  it('slides the window and does not count refused requests', async () => {
    expect(await take('slide', 60, 2)).toMatchObject({ allowed: true });
    await age('slide', 40);
    expect(await take('slide', 60, 2)).toMatchObject({ allowed: true });
    for (let attempt = 0; attempt < 5; attempt += 1) {
      expect(await take('slide', 60, 2)).toMatchObject({ allowed: false });
    }
    // The first request leaves the window; the second is still inside it.
    await age('slide', 21);
    expect(await take('slide', 60, 2)).toEqual({ allowed: true, remaining: 0, reset: 60 });
    expect(await take('slide', 60, 2)).toMatchObject({ allowed: false });
  });

  it('keeps its counters when install.sh runs again', async () => {
    expect(await take('reinstall', 60, 1)).toMatchObject({ allowed: true });
    await pool.query(LIMITER);
    expect(await take('reinstall', 60, 1)).toMatchObject({ allowed: false });
  });

  it('removes buckets that no longer count for anything', async () => {
    for (const bucket of ['stale-1', 'stale-2', 'stale-3']) {
      await take(bucket, 60, 5);
      await age(bucket, 61);
    }
    await take('live', 60, 5);
    await take('new', 60, 5);

    const left = await pool.query(
      `SELECT bucket FROM rate_limit_private.buckets
        WHERE bucket ~ '^(stale|live|new)' ORDER BY bucket`,
    );
    expect(left.rows.map(({ bucket }) => bucket)).toEqual(['live', 'new']);
  });

  it('is closed to every role but the application', async () => {
    for (const role of ['anon', 'authenticated'] as const) {
      await expect(take('closed', 60, 1, role)).rejects.toMatchObject({ code: '42501' });
    }
  });

  it.each([
    ['an empty bucket', '', 60, 1],
    ['no window', 'input', 0, 1],
    ['no limit', 'input', 60, 0],
  ])('refuses %s', async (_name, bucket, windowSeconds, max) => {
    await expect(take(bucket, windowSeconds, max)).rejects.toMatchObject({ code: '22023' });
  });
});
