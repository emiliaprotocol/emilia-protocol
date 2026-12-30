// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from 'vitest';

import { getAgentRecordConfigurationReadiness } from '../lib/agent-record/readiness';
import { getAgentRecordRuntimeReadiness } from '../lib/agent-record/runtime-readiness';
import { getAgentRecordSigningConfig } from '../lib/env';

const SECRETS = Object.freeze({
  signingKey: Buffer.alloc(32, 7).toString('base64'),
  upstashToken: 'upstash-secret-token-for-readiness-test',
  serviceRoleKey: 'supabase-service-role-secret-for-readiness-test',
  creationCapability: `earc1_${'4'.repeat(64)}`,
});

function productionEnvironment(overrides: Record<string, string | undefined> = {}) {
  return {
    NODE_ENV: 'production',
    EP_COMMIT_SIGNING_KEY: SECRETS.signingKey,
    EP_AGENT_RECORD_SIGNING_KEY_ID: 'agent-record-signing-2026-08',
    UPSTASH_REDIS_REST_URL: 'https://rate-limit.example',
    UPSTASH_REDIS_REST_TOKEN: SECRETS.upstashToken,
    NEXT_PUBLIC_SUPABASE_URL: 'https://database.example',
    SUPABASE_SERVICE_ROLE_KEY: SECRETS.serviceRoleKey,
    EP_AGENT_RECORD_CREATION_CAPABILITY: SECRETS.creationCapability,
    ...overrides,
  };
}

type DataApiAnswer = Readonly<{
  data: unknown;
  error: Readonly<{ code: string }> | null;
  status: number;
}>;

function returned(data: unknown): DataApiAnswer {
  return { data, error: null, status: 200 };
}

function refused(code: string, status: number): DataApiAnswer {
  return { data: null, error: { code }, status };
}

// What the Data API (PostgREST) answers on a healthy deployment, with the HTTP
// status it records. It maps 22023 to 400 and every P0 code but P0001 to 500.
const HEALTHY_ANSWERS: Readonly<Record<string, DataApiAnswer>> = Object.freeze({
  check_agent_record_creation_capability: returned(true),
  check_agent_record_readers: returned(true),
  check_agent_record_storage_contract: returned(true),
  create_agent_record_with_capability: refused('22023', 400),
  read_agent_adoption_session: refused('P0002', 500),
  read_agent_record_public: refused('P0002', 500),
  read_agent_record_refusal_source: refused('P0002', 500),
  revoke_agent_record: refused('22023', 400),
});
const HEALTHY_CALLS = [
  'check_agent_record_creation_capability',
  'check_agent_record_readers',
  'check_agent_record_storage_contract',
  'create_agent_record_with_capability',
  'revoke_agent_record',
];
const DIRECT_READERS = [
  'read_agent_adoption_session',
  'read_agent_record_public',
  'read_agent_record_refusal_source',
];
// The database has not had the migration that adds the reader check.
const NO_READER_CHECK = Object.freeze({
  check_agent_record_readers: refused('PGRST202', 404),
});

/** The part of a supabase-js query builder the readiness check uses. */
function query(answer: Promise<DataApiAnswer>) {
  return Object.assign(answer, { abortSignal: () => answer });
}

function dataApiClient(overrides: Readonly<Record<string, DataApiAnswer>> = {}) {
  const answers: DataApiAnswer[] = [];
  const rpc = vi.fn((name: string, _args?: Readonly<Record<string, unknown>>) => {
    const answer = overrides[name] ?? HEALTHY_ANSWERS[name] ?? refused('PGRST202', 404);
    answers.push(answer);
    return query(Promise.resolve(answer));
  });
  return { rpc, answers, called: () => rpc.mock.calls.map(([name]) => name).sort() };
}

function checkReadiness(
  client: { rpc: unknown },
  options: Readonly<{ probeTimeoutMs?: number }> = {},
) {
  return getAgentRecordRuntimeReadiness({
    environment: productionEnvironment(),
    client: client as never,
    useCache: false,
    ...options,
  });
}

describe('Agent Record runtime readiness', () => {
  it('requires every production configuration component without returning secret values', () => {
    const ready = getAgentRecordConfigurationReadiness(productionEnvironment());
    expect(ready).toMatchObject({
      enforced: true,
      ready: true,
      checks: {
        signing_key: true,
        durable_rate_limiting: true,
        database_configuration: true,
        database_creation_authorization: true,
      },
      unavailable: [],
    });

    for (const [missing, dependency] of [
      ['EP_COMMIT_SIGNING_KEY', 'signing_key'],
      ['UPSTASH_REDIS_REST_URL', 'durable_rate_limiting'],
      ['UPSTASH_REDIS_REST_TOKEN', 'durable_rate_limiting'],
      ['NEXT_PUBLIC_SUPABASE_URL', 'database_configuration'],
      ['SUPABASE_SERVICE_ROLE_KEY', 'database_configuration'],
      ['EP_AGENT_RECORD_CREATION_CAPABILITY', 'database_creation_authorization'],
    ] as const) {
      const result = getAgentRecordConfigurationReadiness(
        productionEnvironment({ [missing]: undefined }),
      );
      expect(result.ready, missing).toBe(false);
      expect(result.unavailable, missing).toContain(dependency);
    }

    const serialized = JSON.stringify(ready);
    for (const secret of Object.values(SECRETS)) expect(serialized).not.toContain(secret);
  });

  it('accepts the rate limiter in the own database of an install without egress', () => {
    const withoutUpstash = {
      UPSTASH_REDIS_REST_URL: undefined,
      UPSTASH_REDIS_REST_TOKEN: undefined,
    };
    for (const [backend, ready] of [['postgres', true], ['memory', false], [undefined, false]] as const) {
      const result = getAgentRecordConfigurationReadiness(productionEnvironment({
        ...withoutUpstash,
        EP_RATE_LIMIT_BACKEND: backend,
      }));
      expect(result.ready, String(backend)).toBe(ready);
      expect(result.checks.durable_rate_limiting, String(backend)).toBe(ready);
    }
  });

  it('rejects malformed signing material and reserved signing key ids', () => {
    for (const overrides of [
      { EP_COMMIT_SIGNING_KEY: 'not-a-seed' },
      { EP_AGENT_RECORD_SIGNING_KEY_ID: 'constructor' },
      { EP_AGENT_RECORD_SIGNING_KEY_ID: 'unsafe key id' },
    ]) {
      const result = getAgentRecordConfigurationReadiness(productionEnvironment(overrides));
      expect(result.ready).toBe(false);
      expect(result.checks.signing_key).toBe(false);
    }
  });

  it('is not ready while EP_COMMIT_SIGNING_KEYS cannot be read, because the signer refuses then', () => {
    const key = Buffer.alloc(32, 3).toString('base64');
    for (const [value, ready] of [
      ['{not json', false],
      ['[]', false],
      ['null', false],
      ['"text"', false],
      [`{"old":"${key}","old":"${key}"}`, false],
      ['', true],
      ['{}', true],
      [`{"old":"${key}"}`, true],
      // Useless, but it does not stop the signer: /api/health reports it.
      ['{"old":"not a key"}', true],
    ] as const) {
      const environment = productionEnvironment({ EP_COMMIT_SIGNING_KEYS: value });
      const result = getAgentRecordConfigurationReadiness(environment);
      expect(result.ready, value).toBe(ready);
      expect(result.unavailable, value).toEqual(ready ? [] : ['signing_key']);

      for (const [name, setting] of Object.entries(environment)) vi.stubEnv(name, setting);
      if (ready) expect(getAgentRecordSigningConfig, value).not.toThrow();
      else expect(getAgentRecordSigningConfig, value).toThrow('EP_COMMIT_SIGNING_KEYS');
      vi.unstubAllEnvs();
    }
  });

  it('checks the commit key label only when Agent Records have none of their own', () => {
    const readyWith = (own: string | undefined, commit: string) => getAgentRecordConfigurationReadiness(
      productionEnvironment({ EP_AGENT_RECORD_SIGNING_KEY_ID: own, EP_COMMIT_SIGNING_KEY_ID: commit }),
    ).ready;
    expect(readyWith(undefined, 'commit-key-2027')).toBe(true);
    expect(readyWith(undefined, 'unsafe key id')).toBe(false);
    expect(readyWith('agent-record-key', 'unsafe key id')).toBe(true);
  });

  it('rejects a malformed database creation capability', () => {
    for (const value of [
      'not-a-capability',
      `earc1_${'A'.repeat(64)}`,
      `earc1_${'a'.repeat(63)}`,
    ]) {
      const result = getAgentRecordConfigurationReadiness(productionEnvironment({
        EP_AGENT_RECORD_CREATION_CAPABILITY: value,
      }));
      expect(result.ready).toBe(false);
      expect(result.checks.database_creation_authorization).toBe(false);
    }
  });

  it('keeps non-production development usable without operated dependencies', async () => {
    const client = dataApiClient();
    const result = await getAgentRecordRuntimeReadiness({
      environment: { NODE_ENV: 'test' },
      client: client as never,
      useCache: false,
    });

    expect(result).toMatchObject({ enforced: false, ready: true });
    expect(client.rpc).not.toHaveBeenCalled();
  });

  it('probes all deployed RPC entry points with inert non-secret inputs', async () => {
    const client = dataApiClient();
    const result = await checkReadiness(client);

    expect(result).toMatchObject({
      enforced: true,
      ready: true,
      checks: { database_rpcs: true },
      unavailable: [],
    });
    expect(client.called()).toEqual(HEALTHY_CALLS);
    const createProbe = client.rpc.mock.calls.find(
      ([name]) => name === 'create_agent_record_with_capability',
    );
    expect(Object.keys(createProbe?.[1] ?? {}).sort()).toEqual([
      'p_action_digest',
      'p_adoption_id',
      'p_adoption_session_token',
      'p_bond_digest',
      'p_bond_id',
      'p_creation_capability',
      'p_observed_at',
      'p_owner_token',
      'p_public_projection',
      'p_record_id',
      'p_refusal_digest',
      'p_refused_at',
      'p_retention_expires_at',
      'p_source_artifact_digest',
      'p_source_attempt_id',
      'p_source_commitment',
      'p_source_session_id',
      'p_source_token',
    ].sort());
    const serialized = JSON.stringify(result);
    for (const secret of Object.values(SECRETS)) expect(serialized).not.toContain(secret);
  });

  it('draws no server error from the Data API while it is healthy', async () => {
    const client = dataApiClient();

    expect((await checkReadiness(client)).ready).toBe(true);
    // Supabase raises its error-rate alarm on 5xx answers. A healthy check that
    // causes them hides a real outage.
    expect(client.answers.map(({ status }) => status).sort()).toEqual([200, 200, 200, 400, 400]);
  });

  it('fails closed when the database capability does not match production configuration', async () => {
    const result = await checkReadiness(dataApiClient({
      check_agent_record_creation_capability: returned(false),
      create_agent_record_with_capability: refused('42501', 403),
    }));

    expect(result.ready).toBe(false);
    expect(result.checks.database_creation_authorization).toBe(false);
    expect(result.unavailable).toContain('database_creation_authorization');
  });

  it.each([
    ['the storage contract is broken', { check_agent_record_storage_contract: returned(false) }],
    ['the creator is missing', { create_agent_record_with_capability: refused('PGRST202', 404) }],
    ['the creator accepts null input', { create_agent_record_with_capability: returned({}) }],
    ['the revoker is missing', { revoke_agent_record: refused('PGRST202', 404) }],
    ['a reader answers for an unknown identifier', { check_agent_record_readers: returned(false) }],
    ['service_role may not execute a reader', { check_agent_record_readers: refused('42501', 403) }],
    ['a reader is missing', { check_agent_record_readers: refused('42883', 404) }],
    ['the reader check times out', { check_agent_record_readers: refused('57014', 500) }],
  ])('fails closed when %s', async (_name, fault: Record<string, DataApiAnswer>) => {
    const client = dataApiClient(fault);
    const result = await checkReadiness(client);

    expect(result.ready).toBe(false);
    expect(result.checks.database_rpcs).toBe(false);
    expect(result.unavailable).toEqual(['database_rpcs']);
    // No fault sends the check back to the direct readers.
    expect(client.called()).toEqual(HEALTHY_CALLS);
  });

  it('asks the readers directly while the database lacks the reader check', async () => {
    const client = dataApiClient(NO_READER_CHECK);

    expect((await checkReadiness(client)).ready).toBe(true);
    expect(client.called()).toEqual([...HEALTHY_CALLS, ...DIRECT_READERS].sort());

    for (const reader of DIRECT_READERS) {
      const result = await checkReadiness(dataApiClient({
        ...NO_READER_CHECK,
        [reader]: refused('PGRST202', 404),
      }));
      expect(result.ready, reader).toBe(false);
      expect(result.unavailable, reader).toEqual(['database_rpcs']);
    }
  });

  it('does not touch the database when production configuration is incomplete', async () => {
    const client = dataApiClient();
    const result = await getAgentRecordRuntimeReadiness({
      environment: productionEnvironment({ EP_COMMIT_SIGNING_KEY: undefined }),
      client: client as never,
      useCache: false,
    });

    expect(result).toMatchObject({
      enforced: true,
      ready: false,
      checks: {
        signing_key: false,
        database_creation_authorization: false,
        database_rpcs: false,
      },
    });
    expect(client.rpc).not.toHaveBeenCalled();
  });

  it('turns transport exceptions from every probe into one fail-closed result', async () => {
    const client = {
      rpc: vi.fn(() => query(Promise.reject(new Error('database transport unavailable')))),
    };
    const result = await checkReadiness(client);

    expect(client.rpc).toHaveBeenCalledTimes(5);
    expect(result).toMatchObject({
      enforced: true,
      ready: false,
      checks: {
        database_creation_authorization: false,
        database_rpcs: false,
      },
    });
    expect(result.unavailable).toEqual([
      'database_creation_authorization',
      'database_rpcs',
    ]);
  });

  it('stops waiting for a database that does not answer in time', async () => {
    const signals = new Set<AbortSignal>();
    const client = {
      // As supabase-js does, settle with an error once the request is aborted.
      rpc: vi.fn(() => ({
        abortSignal: (signal: AbortSignal) => {
          signals.add(signal);
          return new Promise<DataApiAnswer>((resolve) => {
            signal.addEventListener('abort', () => resolve(refused('', 0)));
          });
        },
      })),
    };
    const result = await checkReadiness(client, { probeTimeoutMs: 20 });

    expect(result.ready).toBe(false);
    expect(result.unavailable).toEqual(['database_creation_authorization', 'database_rpcs']);
    // One limit covers the whole check, and no call escapes it.
    expect(client.rpc).toHaveBeenCalledTimes(5);
    expect([...signals].map(({ aborted }) => aborted)).toEqual([true]);
  });

  it('deduplicates in-flight probes and reuses only an unexpired readiness result', async () => {
    let release!: () => void;
    const blocked = new Promise<void>((resolve) => { release = resolve; });
    const client = {
      rpc: vi.fn((name: string) => query(blocked.then(() => HEALTHY_ANSWERS[name]))),
    };

    const first = getAgentRecordRuntimeReadiness({
      environment: productionEnvironment(),
      client: client as never,
      now: 1_000,
      useCache: true,
    });
    const concurrent = getAgentRecordRuntimeReadiness({
      environment: productionEnvironment(),
      client: client as never,
      now: 1_000,
      useCache: true,
    });
    release();
    const [firstResult, concurrentResult] = await Promise.all([first, concurrent]);

    expect(firstResult.ready).toBe(true);
    expect(concurrentResult).toBe(firstResult);
    expect(client.rpc).toHaveBeenCalledTimes(5);

    const cached = await getAgentRecordRuntimeReadiness({
      environment: productionEnvironment(),
      client: client as never,
      now: 1_001,
      useCache: true,
    });
    expect(cached).toBe(firstResult);
    expect(client.rpc).toHaveBeenCalledTimes(5);

    const refreshed = await getAgentRecordRuntimeReadiness({
      environment: productionEnvironment(),
      client: client as never,
      now: 31_001,
      useCache: true,
    });
    expect(refreshed.ready).toBe(true);
    expect(refreshed).not.toBe(firstResult);
    expect(client.rpc).toHaveBeenCalledTimes(10);
  });
});
