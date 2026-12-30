// SPDX-License-Identifier: Apache-2.0
/**
 * /signup must hand out a key that works in production.
 *
 * Runs what the page sends through the real route, with the switches a
 * production deployment has by default, and follows the commands it shows.
 */
import { readFileSync } from 'node:fs';
import { NextRequest } from 'next/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const stored: Record<string, any[]> = {};
vi.mock('@/lib/write-guard', () => ({
  getGuardedClient: () => ({
    from: (table: string) => ({
      insert: (row: any) => {
        (stored[table] ??= []).push(row);
        const answer = { data: { id: 'row-1' }, error: null };
        return { select: () => ({ single: async () => answer }), then: (done: any) => done({ data: null, error: null }) };
      },
    }),
  }),
}));

import { FIRST_ACTIONS, START_FREE_PATH, startFreeBody } from '@/lib/start-free';
import { OBSERVE_PRECHECK_PATHS } from '@/lib/auth/protocol-request-authorization';
import { POST as provision } from '@/app/api/pilot/sandbox/provision/route';
import { POST as registerEntity } from '@/app/api/entities/register/route';

const post = (path: string, body: unknown) => new NextRequest(`https://www.emiliaprotocol.ai${path}`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
});
const page = readFileSync(new URL('../app/signup/page.tsx', import.meta.url), 'utf8');

beforeEach(() => {
  for (const table of Object.keys(stored)) delete stored[table];
  vi.stubEnv('NODE_ENV', 'production');
  vi.stubEnv('EP_ENABLE_PUBLIC_ENTITY_REGISTRATION', '');
  vi.stubEnv('EP_SECRET_KEY', '07'.repeat(32));
});
afterEach(() => vi.unstubAllEnvs());

describe('the sign-up page', () => {
  it('asks only the route behind START_FREE_PATH, and that route is the one tested here', () => {
    expect(START_FREE_PATH).toBe('/api/pilot/sandbox/provision');
    expect(page.match(/fetch\(\s*[^,)]+/g)).toEqual(['fetch(START_FREE_PATH']);
  });

  it.each(FIRST_ACTIONS.map(([value]) => value))('gets a key and two commands that this key may run: %s', async (first) => {
    const res = await provision(post(START_FREE_PATH, startFreeBody({ name: '  Acme invoice agent ', first })));
    expect(res.status).toBe(201);
    const result = await res.json();

    expect(result.api_key).toMatch(/^ep_live_[a-f0-9]{64}$/);
    expect(result.organization_id).toBe(stored.entities[0].organization_id);
    expect(stored.entities[0].display_name).toBe('Pilot · Acme invoice agent');
    expect(stored.api_keys[0].permissions).toEqual(['observe']);

    const [, url] = result.try_now.curl.match(/^curl -s https:\/\/www\.emiliaprotocol\.ai(\S+)/);
    expect(OBSERVE_PRECHECK_PATHS).toContain(url);
    expect(result.try_now.curl).toContain(`authorization: Bearer ${result.api_key}`);
    const body = JSON.parse(result.try_now.curl.match(/-d '(.*)'$/s)[1]);
    expect(body).toMatchObject({ organization_id: result.organization_id, enforcement_mode: 'observe' });
    expect(result.try_now.report_curl).toContain('/api/pilot/sandbox/report');
  });

  it('closes together with registration in an air-gapped install, and only there', async () => {
    const attempt = () => provision(post(START_FREE_PATH, startFreeBody({ name: 'Acme', first: FIRST_ACTIONS[0][0] })));
    vi.stubEnv('EP_ENABLE_PUBLIC_ENTITY_REGISTRATION', 'false');
    expect((await attempt()).status).toBe(201);
    for (const table of Object.keys(stored)) delete stored[table];

    // What deploy/airgap/docker-compose.airgap.yml sets.
    vi.stubEnv('EP_AIRGAP', '1');
    const refused = await attempt();
    expect(refused.status).toBe(403);
    expect((await refused.json()).type).toMatch(/self_serve_registration_disabled$/);
    expect(stored).toEqual({});

    vi.stubEnv('EP_ENABLE_PUBLIC_ENTITY_REGISTRATION', 'true');
    expect((await attempt()).status).toBe(201);
  });

  it('cannot use entity registration instead: production keeps it closed', async () => {
    const res = await registerEntity(post('/api/entities/register', {
      entity_id: 'acme-agent', display_name: 'Acme', entity_type: 'agent', description: 'Pays invoices',
    }));
    expect(res.status).toBe(403);
  });
});
