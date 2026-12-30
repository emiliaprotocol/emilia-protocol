// SPDX-License-Identifier: Apache-2.0
//
// Sweep: when an API key cannot be looked up, no route may call it invalid. A
// caller told 401 in an outage replaces a key that works, and docs/api/ERRORS.md
// promises 503 auth_service_unavailable. This calls every handler under app/api
// with a key check that fails, so a new route cannot bring the problem back.

import fs from 'node:fs';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { afterEach, expect, it, vi } from 'vitest';
import { AuthUnavailableError } from '@/lib/errors';

let keyChecks = 0;

vi.mock('@/lib/supabase', async (importOriginal) => ({
  ...await importOriginal<object>(),
  getServiceClient: () => unreachableDatabase,
  authenticateRequest: async () => {
    keyChecks += 1;
    return { error: 'Authentication service unavailable', code: 'auth_service_unavailable', status: 503 };
  },
}));
vi.mock('@/lib/cloud/auth', () => ({
  authenticateCloudRequest: async () => {
    keyChecks += 1;
    throw new AuthUnavailableError({ message: 'TypeError: fetch failed' });
  },
}));

/** Every query fails at once. Some handlers build one before they look at the key. */
const unreachableDatabase: any = new Proxy({}, {
  get: (_target, key) => (key === 'then'
    ? (resolve: (answer: object) => void) => resolve({ data: null, count: null, error: { message: 'TypeError: fetch failed', details: '', hint: '', code: '' } })
    : () => unreachableDatabase),
});

const ROOT = path.resolve(import.meta.dirname, '..');
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

/** Handlers that answer without the key; what they leave out is reviewed here. */
const ANSWER_WITHOUT_THE_KEY = ['GET app/api/policies/route.ts']; // the public list, without thresholds

function routeFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) return routeFiles(file);
    return entry.name === 'route.ts' ? [path.relative(ROOT, file)] : [];
  });
}

function request(method: string): NextRequest {
  return new NextRequest('https://ep.test/api/sweep?entity_id=x', {
    method,
    headers: { authorization: `Bearer ep_live_${'0'.repeat(64)}`, 'content-type': 'application/json' },
    ...(['GET', 'HEAD'].includes(method) ? {} : { body: JSON.stringify({ entity_id: 'x' }) }),
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

it('no route calls an API key invalid when it cannot be looked up', async () => {
  for (const level of ['error', 'warn', 'log'] as const) vi.spyOn(console, level).mockImplementation(() => {});
  vi.stubGlobal('fetch', async () => { throw new TypeError('fetch failed'); });
  vi.stubEnv('MOBILE_DEMO_ENABLED', 'true'); // off, its route answers 404 before it looks at the key
  const params = Promise.resolve(new Proxy({}, { get: (_target, key) => (key === 'then' ? undefined : 'x') }));
  const answers: Record<string, string> = {};
  const unreached: string[] = [];

  for (const file of routeFiles(path.join(ROOT, 'app/api'))) {
    const route = await import(/* @vite-ignore */ path.join(ROOT, file));
    let reached = false;
    for (const method of METHODS.filter((name) => typeof route[name] === 'function')) {
      keyChecks = 0;
      const response: Response = await route[method](request(method), { params });
      if (keyChecks === 0) continue;
      reached = true;
      const code = response.status === 503 && (await response.text()).includes('auth_service_unavailable');
      answers[`${method} ${file}`] = code ? 'ok' : `answers ${response.status}`;
    }
    const checksKey = /await authenticate(?:Cloud)?Request\(/.test(fs.readFileSync(path.join(ROOT, file), 'utf8'));
    if (checksKey && !reached) unreached.push(file);
  }

  const wrong = Object.entries(answers).filter(([name, answer]) => answer !== 'ok' && !ANSWER_WITHOUT_THE_KEY.includes(name));
  expect(wrong).toEqual([]);
  expect(unreached).toEqual([]);
  expect(Object.keys(answers).length).toBeGreaterThan(100);
}, 120_000);
