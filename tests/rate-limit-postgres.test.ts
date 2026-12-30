// SPDX-License-Identifier: Apache-2.0
//
// The Postgres rate limiter of a deployment without egress: when it is chosen,
// what it asks the database, and what happens when the database does not answer.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const NAMES = [
  'NODE_ENV', 'EP_RATE_LIMIT_BACKEND', 'EP_POSTGREST_DIRECT', 'NEXT_PUBLIC_SUPABASE_URL',
  'SUPABASE_SERVICE_ROLE_KEY', 'UPSTASH_REDIS_REST_URL', 'UPSTASH_REDIS_REST_TOKEN',
] as const;
const original = Object.fromEntries(NAMES.map((name) => [name, process.env[name]]));
const AIRGAP = {
  NODE_ENV: 'production',
  EP_RATE_LIMIT_BACKEND: 'postgres',
  EP_POSTGREST_DIRECT: 'true',
  NEXT_PUBLIC_SUPABASE_URL: 'http://rest:3000',
  SUPABASE_SERVICE_ROLE_KEY: 'service-role-token',
};
const UPSTASH = {
  UPSTASH_REDIS_REST_URL: 'https://redis.example',
  UPSTASH_REDIS_REST_TOKEN: 'redis-token',
};
const fetchMock = vi.fn();

function setEnvironment(values: Record<string, string | undefined>): void {
  for (const name of NAMES) {
    if (values[name] === undefined) delete process.env[name];
    else process.env[name] = values[name];
  }
}

/** The limiter reads its configuration once, when it is loaded. */
async function loadLimiter(environment: Record<string, string | undefined>) {
  setEnvironment(environment);
  vi.resetModules();
  return import('../lib/rate-limit');
}

function answer(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  setEnvironment(original);
  vi.resetModules();
});

describe('choosing the Postgres rate limiter', () => {
  it.each([
    ['an air-gapped install', AIRGAP, 'postgres'],
    ['an explicit choice next to Upstash settings', { ...AIRGAP, ...UPSTASH }, 'postgres'],
    ['the hosted service', { ...AIRGAP, ...UPSTASH, EP_RATE_LIMIT_BACKEND: undefined }, 'upstash-redis'],
    ['a misspelled choice', { ...AIRGAP, EP_RATE_LIMIT_BACKEND: 'postgress' }, 'in-memory'],
    ['a choice without a database', { ...AIRGAP, NEXT_PUBLIC_SUPABASE_URL: undefined }, 'in-memory'],
  ])('%s', async (_name, environment, backend) => {
    expect((await loadLimiter(environment)).rateLimitBackend()).toBe(backend);
  });

  it('never lets a sensitive write through on memory when the choice is unusable', async () => {
    for (const unusable of [
      { EP_RATE_LIMIT_BACKEND: 'postgress' },
      { NEXT_PUBLIC_SUPABASE_URL: undefined },
      { SUPABASE_SERVICE_ROLE_KEY: undefined },
    ]) {
      const { checkRateLimit } = await loadLimiter({ ...AIRGAP, ...unusable });
      expect(await checkRateLimit('client', 'protocol_write')).toMatchObject({
        allowed: false,
        error: 'durable_rate_limit_required',
      });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('asking the database', () => {
  it.each([
    ['PostgREST directly', AIRGAP, 'http://rest:3000/rpc/take_rate_limit'],
    [
      'PostgREST behind Supabase',
      { ...AIRGAP, EP_POSTGREST_DIRECT: undefined, NEXT_PUBLIC_SUPABASE_URL: 'https://db.example/' },
      'https://db.example/rest/v1/rpc/take_rate_limit',
    ],
  ])('calls %s with the limit of the category', async (_name, environment, endpoint) => {
    const { checkRateLimit, RATE_LIMITS } = await loadLimiter(environment);
    fetchMock.mockResolvedValue(answer(200, { allowed: true, remaining: 59, reset: 60 }));

    expect(await checkRateLimit('10.0.0.7', 'protocol_write'))
      .toEqual({ allowed: true, remaining: 59, reset: 60 });
    const [url, request] = fetchMock.mock.calls[0];
    expect(url).toBe(endpoint);
    expect(request.headers).toMatchObject({
      apikey: 'service-role-token',
      Authorization: 'Bearer service-role-token',
    });
    expect(JSON.parse(request.body)).toEqual({
      p_bucket: 'protocol_write:10.0.0.7',
      p_window_seconds: RATE_LIMITS.protocol_write.window,
      p_max: RATE_LIMITS.protocol_write.max,
    });
  });

  it('passes a refusal on as an ordinary limit, not as an outage', async () => {
    const { checkRateLimit } = await loadLimiter(AIRGAP);
    fetchMock.mockResolvedValue(answer(200, { allowed: false, remaining: 0, reset: 17 }));

    expect(await checkRateLimit('10.0.0.7', 'protocol_write'))
      .toEqual({ allowed: false, remaining: 0, reset: 17 });
  });

  it.each([
    ['the function is missing', () => Promise.resolve(answer(404, { code: 'PGRST202' }))],
    ['the database fails', () => Promise.resolve(answer(500, { code: '57014' }))],
    ['the request fails', () => Promise.reject(new TypeError('fetch failed'))],
    ['the answer is not JSON', () => Promise.resolve(new Response('<html>'))],
    ['the answer has another shape', () => Promise.resolve(answer(200, { allowed: 'yes' }))],
    ['the answer is empty', () => Promise.resolve(answer(200, null))],
  ])('refuses sensitive requests and admits reads when %s', async (_name, respond) => {
    const { checkRateLimit } = await loadLimiter(AIRGAP);
    fetchMock.mockImplementation(respond);

    const refused = { allowed: false, remaining: 0, reset: 60, error: 'rate_limit_unavailable' };
    expect(await checkRateLimit('10.0.0.7', 'protocol_write')).toEqual(refused);
    expect(await checkRateLimit('10.0.0.7', 'public_verify', { requireDurable: true })).toEqual(refused);
    // -1 tells callers that this is an outage and not a real count.
    expect(await checkRateLimit('10.0.0.7', 'read')).toEqual({ allowed: true, remaining: -1, reset: 60 });
  });
});
