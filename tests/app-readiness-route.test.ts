// SPDX-License-Identifier: Apache-2.0

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  readiness: vi.fn(),
  logged: vi.fn(),
}));

vi.mock('@/lib/agent-record/runtime-readiness', () => ({
  getAgentRecordRuntimeReadiness: mocks.readiness,
}));

vi.mock('@/lib/logger.js', () => ({ logger: { info() {}, warn() {}, error: mocks.logged } }));

const Health = await import('../app/api/health/route');
const Live = await import('../app/api/live/route');
const { _resetForTesting } = await import('../lib/guard-evidence-receipt');

describe('application liveness and readiness HTTP contract', () => {
  beforeEach(() => {
    mocks.readiness.mockReset();
  });

  it('returns an exact non-disclosing 200 only when runtime dependencies are ready', async () => {
    mocks.readiness.mockResolvedValue({
      ready: true,
      checks: {
        signing_key: true,
        durable_rate_limiting: true,
        database_configuration: true,
        database_creation_authorization: true,
        database_rpcs: true,
      },
    });

    const response = await Health.GET();

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: 'ready' });
    expect(response.headers.get('cache-control')).toBe('no-store, no-cache, must-revalidate');
  });

  it('fails closed with an exact non-disclosing 503 on false or thrown readiness', async () => {
    for (const result of [
      { kind: 'result', value: { ready: false, unavailable: ['database_rpcs'] } },
      { kind: 'error', value: new Error('database detail must not escape') },
    ] as const) {
      if (result.kind === 'result') mocks.readiness.mockResolvedValueOnce(result.value);
      else mocks.readiness.mockRejectedValueOnce(result.value);

      const response = await Health.GET();

      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ status: 'not_ready' });
      expect(response.headers.get('cache-control')).toBe('no-store, no-cache, must-revalidate');
    }
  });

  describe('commit signing configuration', () => {
    const SEED = Buffer.alloc(32, 7).toString('base64');
    const OTHER_KEY = Buffer.alloc(32, 9).toString('base64');

    async function healthWith(variables: Record<string, string>, nodeEnv = 'production') {
      mocks.readiness.mockResolvedValue({ ready: true });
      mocks.logged.mockReset();
      vi.stubEnv('NODE_ENV', nodeEnv);
      for (const [name, value] of Object.entries({
        EP_COMMIT_SIGNING_KEY: SEED, EP_COMMIT_SIGNING_KEY_ID: '', EP_COMMIT_SIGNING_KEYS: '',
        EP_AGENT_RECORD_SIGNING_KEY_ID: '', ...variables,
      })) vi.stubEnv(name, value);
      _resetForTesting();
      const response = await Health.GET();
      return { status: response.status, body: await response.json() };
    }
    afterEach(() => { vi.unstubAllEnvs(); _resetForTesting(); });

    it.each([
      ['a map that is not JSON', { EP_COMMIT_SIGNING_KEYS: '{not json' }, 'invalid JSON or structure'],
      ['a map that is not an object', { EP_COMMIT_SIGNING_KEYS: '[]' }, 'invalid JSON or structure'],
      ['a public key in the wrong form', { EP_COMMIT_SIGNING_KEYS: `{"old-key":"MCowBQYDK2VwAyEA${OTHER_KEY}"}` }, 'public key: old-key'],
      ['the current label with another key', { EP_COMMIT_SIGNING_KEYS: `{"ep-signing-key-1":"${OTHER_KEY}"}` }, 'different public key under "ep-signing-key-1"'],
      ['the Agent Record label with another key', {
        EP_COMMIT_SIGNING_KEYS: `{"record-key":"${OTHER_KEY}"}`, EP_AGENT_RECORD_SIGNING_KEY_ID: 'record-key',
      }, 'different public key under "record-key"'],
      ['a label that is not safe', { EP_COMMIT_SIGNING_KEY_ID: 'my key' }, 'EP_COMMIT_SIGNING_KEY_ID must be'],
      ['no key', { EP_COMMIT_SIGNING_KEY: '' }, 'EP_COMMIT_SIGNING_KEY is not set'],
    ])('answers 503 for %s, and only the server log says why', async (_case, variables, reason) => {
      expect(await healthWith(variables)).toEqual({ status: 503, body: { status: 'not_ready' } });
      expect(JSON.stringify(mocks.logged.mock.calls)).toContain(JSON.stringify(reason).slice(1, -1));
      expect(JSON.stringify(mocks.logged.mock.calls)).not.toContain(SEED);
    });

    it('answers 200 with a kept key, with a new label, and outside production', async () => {
      const kept = { EP_COMMIT_SIGNING_KEYS: `{"old-key":"${OTHER_KEY}"}` };
      expect((await healthWith(kept)).status).toBe(200);
      expect((await healthWith({ ...kept, EP_COMMIT_SIGNING_KEY_ID: 'commit-key-2027' })).status).toBe(200);
      expect((await healthWith({ EP_COMMIT_SIGNING_KEYS: '{not json' }, 'test')).status).toBe(200);
      expect(mocks.logged).not.toHaveBeenCalled();
    });
  });

  it('keeps process liveness independent from database readiness', async () => {
    mocks.readiness.mockRejectedValue(new Error('database offline'));

    const response = await Live.GET();

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: 'live' });
    expect(response.headers.get('cache-control')).toBe('no-store, no-cache, must-revalidate');
    expect(mocks.readiness).not.toHaveBeenCalled();
  });
});
