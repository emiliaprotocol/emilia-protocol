// SPDX-License-Identifier: Apache-2.0
//
// supabase-js always asks for <url>/rest/v1/<path>. An air-gapped install talks
// to PostgREST itself, which serves <url>/<path> and answers anything else with
// 404. Uses the real supabase-js.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { getServiceClient } from '../lib/supabase';

const NAMES = ['NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'EP_POSTGREST_DIRECT'] as const;
const original = Object.fromEntries(NAMES.map((name) => [name, process.env[name]]));
const requested: string[] = [];

beforeEach(() => {
  requested.length = 0;
  vi.stubGlobal('fetch', vi.fn(async (input: string | URL) => {
    requested.push(String(input));
    return new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } });
  }));
  process.env.NEXT_PUBLIC_SUPABASE_URL = 'http://rest:3000';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'service-role-token';
});

afterEach(() => {
  vi.unstubAllGlobals();
  for (const name of NAMES) {
    if (original[name] === undefined) delete process.env[name];
    else process.env[name] = original[name];
  }
});

async function requestBoth(): Promise<void> {
  const client = getServiceClient();
  await client.rpc('resolve_authenticated_actor', { p_key_hash: 'hash' });
  await client.from('handshakes').select('status').eq('mode', 'mutual');
}

describe('the database client of an air-gapped install', () => {
  it('asks PostgREST without the Supabase path prefix', async () => {
    process.env.EP_POSTGREST_DIRECT = 'true';
    await requestBoth();
    expect(requested).toEqual([
      'http://rest:3000/rpc/resolve_authenticated_actor',
      'http://rest:3000/handshakes?select=status&mode=eq.mutual',
    ]);
  });

  it.each([undefined, 'false', '1'])('keeps the prefix when EP_POSTGREST_DIRECT is %s', async (value) => {
    if (value === undefined) delete process.env.EP_POSTGREST_DIRECT;
    else process.env.EP_POSTGREST_DIRECT = value;
    await requestBoth();
    expect(requested).toEqual([
      'http://rest:3000/rest/v1/rpc/resolve_authenticated_actor',
      'http://rest:3000/rest/v1/handshakes?select=status&mode=eq.mutual',
    ]);
  });
});
