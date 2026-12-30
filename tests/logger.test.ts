import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ProtocolWriteError } from '../lib/errors.js';
import { logger } from '../lib/logger.js';

describe('structured logger redaction', () => {
  afterEach(() => vi.restoreAllMocks());

  it('redacts sensitive fields even in test passthrough mode', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});

    logger.warn('security event', {
      token: 'secret-token',
      nested: { authorization: 'Bearer secret', visible: 'ok' },
    });

    expect(warn).toHaveBeenCalledWith('security event', {
      token: '[REDACTED]',
      nested: { authorization: '[REDACTED]', visible: 'ok' },
    });
  });
});

// The logger picks its output format once, at import, from NODE_ENV. These tests
// load a fresh copy in production mode and read back the JSON line it emits.
describe('production log lines', () => {
  let lastLine: () => string;
  let logError: (msg: string, fields?: unknown) => any;

  beforeEach(async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.resetModules();
    const { logger: productionLogger } = await import('../lib/logger.js');
    const sink = vi.spyOn(console, 'error').mockImplementation(() => {});
    lastLine = () => String(sink.mock.lastCall?.[0]);
    logError = (msg, fields) => {
      productionLogger.error(msg, fields);
      return JSON.parse(lastLine());
    };
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it('says why signing keys are unavailable when EP_COMMIT_SIGNING_KEY is unset', async () => {
    vi.stubEnv('EP_COMMIT_SIGNING_KEY', '');
    const { GET } = await import('../app/api/commit/keys/route.js');

    const response = await GET();

    expect(JSON.parse(lastLine())).toMatchObject({
      level: 'error',
      msg: '[commit-keys] Failed to retrieve signing keys:',
      name: 'Error',
      message: expect.stringContaining('FATAL: EP_COMMIT_SIGNING_KEY is required in production'),
    });
    // The reason is for operators only; the caller still gets the opaque answer.
    expect(response.status).toBe(500);
    expect(await response.text()).not.toContain('EP_COMMIT_SIGNING_KEY');
  });

  describe('describing an error', () => {
    it('logs its name, message, code, status and stack', () => {
      const line = logError('write failed', new ProtocolWriteError('Failed to store commit', { code: 'DB_ERROR', status: 503 }));

      expect(line).toMatchObject({
        msg: 'write failed', name: 'ProtocolWriteError', message: 'Failed to store commit', code: 'DB_ERROR', status: 503,
      });
      expect(line.stack).toMatch(/^at .*logger\.test/);
    });

    it('reads the fields a DOMException inherits from its prototype', () => {
      expect(logError('upstream failed', new DOMException('Timed out', 'TimeoutError')))
        .toMatchObject({ name: 'TimeoutError', message: 'Timed out', code: 23 });
    });

    it('follows error.cause, where fetch puts the actual reason', () => {
      const cause = Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), { code: 'ECONNREFUSED' });

      expect(logError('lookup failed', new TypeError('fetch failed', { cause }))).toMatchObject({
        name: 'TypeError',
        message: 'fetch failed',
        cause: { name: 'Error', message: 'connect ECONNREFUSED 127.0.0.1:5432', code: 'ECONNREFUSED' },
      });
    });

    it('expands errors nested under a key and inside an AggregateError', () => {
      const err = new AggregateError([new Error('first'), new Error('second')], 'every replica failed');

      expect(logError('policy load failed', { handshake_id: 'hs_1', err })).toMatchObject({
        handshake_id: 'hs_1',
        err: { name: 'AggregateError', message: 'every replica failed', errors: [{ message: 'first' }, { message: 'second' }] },
      });
    });

    it('leaves out everything else a library attaches to an error', () => {
      const err = Object.assign(new Error('expired'), {
        payload: { email: 'person@example.com' }, headers: { cookie: 'c' }, body: 'raw request', url: 'https://rpc.example.com/v2/key',
      });

      expect(Object.keys(logError('sign-in failed', { err }).err)).toEqual(['name', 'message', 'stack']);
    });

    // The two shapes supabase-js returns; lib/ wraps them as the cause of its own errors.
    it('keeps the reason of an unreachable database', () => {
      const cause = {
        message: 'TypeError: fetch failed', details: 'TypeError: fetch failed\n\nCaused by: Error: connect ECONNREFUSED (ECONNREFUSED)', hint: '', code: '',
      };

      expect(logError('write failed', new ProtocolWriteError('Failed to store commit', { cause })).cause.details).toContain('ECONNREFUSED');
    });

    it('keeps the row values a database quotes out of the cause', () => {
      const cause = {
        message: 'duplicate key value violates unique constraint "entities_email_key"', details: 'Key (email)=(person@example.com) already exists.', hint: null, code: '23505',
      };

      expect(logError('write failed', new ProtocolWriteError('Failed to store entity', { cause })).cause)
        .toEqual({ message: cause.message, code: '23505' });
    });

    it('stops at three levels, so a circular cause ends', () => {
      const inner = new Error('inner');
      const outer = new Error('outer', { cause: inner });
      inner.cause = outer;

      expect(logError('failed', outer))
        .toMatchObject({ message: 'outer', cause: { message: 'inner', cause: { message: 'outer', cause: '[TRUNCATED]' } } });
    });

    it('cuts a long message, and only after redacting it', () => {
      // The cut falls four characters into the secret, too few to recognize it by.
      const line = logError('failed', new Error(`${'x'.repeat(487)} ep_live_${secret} and more`));

      expect(line.message).toBe(`${'x'.repeat(487)} [REDACTED] a[TRUNCATED]`);
      expect(lastLine()).not.toContain(secret.slice(0, 4));
    });

    it('logs eight frames of the stack at most, and never the message in it', () => {
      const err = new Error('first line\n    at pretend (/not/a/frame.ts:1:1)');
      err.stack = `Error: ${err.message}\n${Array.from({ length: 12 }, (_, i) => `    at frame${i} (/app/lib/commit.ts:${i}:5)`).join('\n')}`;

      expect(logError('failed', err).stack.split('\n'))
        .toEqual(Array.from({ length: 8 }, (_, i) => `at frame${i} (/app/lib/commit.ts:${i}:5)`));
    });

    it('survives a getter that throws', () => {
      const boom = { get() { throw new Error('no'); }, enumerable: true };
      const err = Object.defineProperty(new Error('kept'), 'code', boom);

      expect(logError('failed', { err, plain: Object.defineProperty({ id: 7 }, 'broken', boom) })).toMatchObject({
        err: { message: 'kept', code: '[UNREADABLE]' },
        plain: { id: 7, broken: '[UNREADABLE]' },
      });
    });

    it.each([
      ['a string', 'quota exceeded', { detail: 'quota exceeded' }],
      ['a symbol', Symbol('stop'), { detail: 'Symbol(stop)' }],
      ['null', null, { detail: null }],
      ['a plain object', { reason: 'quota', limit: 10n }, { reason: 'quota', limit: '10' }],
    ])('logs %s that was thrown instead of an error', (_label, thrown, expected) => {
      expect(logError('failed', thrown)).toMatchObject(expected);
    });
  });

  it('redacts sensitive keys around an error and at any depth', () => {
    let deep: object = { password: 'opaque-1' };
    for (let level = 0; level < 12; level += 1) deep = { next: deep };

    const line = logError('denied', { err: new Error('refused'), token: 'opaque-2', request: { id: 'req_1', headers: { authorization: 'opaque-3' } }, deep });

    expect(line).toMatchObject({
      err: { message: 'refused' }, token: '[REDACTED]', request: { id: 'req_1', headers: { authorization: '[REDACTED]' } },
    });
    expect(lastLine()).not.toContain('opaque-');
  });

  it('redacts the context bound to a child logger', async () => {
    const { logger: productionLogger } = await import('../lib/logger.js');

    productionLogger.child({ request_id: 'r1', api_key: 'opaque-4', note: `Bearer ${secret}` }).error('denied');

    expect(JSON.parse(lastLine())).toMatchObject({ msg: 'denied', request_id: 'r1', api_key: '[REDACTED]', note: 'Bearer [REDACTED]' });
  });

  // Assembled at run time so that no scanner reads a fixture as a leaked secret.
  const secret = 'Ab3dEf7hIj9kLm2nOp5qRs8tUv1wXy4z';
  const jwt = [{ alg: 'HS256' }, { sub: 'user_1' }].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.');
  const pem = (edge: string) => `-----${edge} PRIVATE KEY-----`;

  it.each([
    ['a header value fetch rejects', `Headers.append: "${secret}\n${secret}" is an invalid header value.`, 'Headers.append: "[REDACTED]" is an invalid header value.'],
    ['a bearer credential', `upstream refused Bearer ${secret}, retrying`, 'upstream refused Bearer [REDACTED], retrying'],
    ['a connection string', `Failed to parse URL from postgres://app:${secret}@db.example.com/ep`, 'Failed to parse URL from postgres://[REDACTED]'],
    ['URL credentials', `cannot fetch https://app:${secret}@api.example.com/v1`, 'cannot fetch https://[REDACTED]@api.example.com/v1'],
    ['a query parameter', `GET /v1?api_key=${secret}&page=2 failed`, 'GET /v1?api_key=[REDACTED]&page=2 failed'],
    ['a JSON member', `rejected {"client_secret":"${secret}","id":7}`, 'rejected {"client_secret":[REDACTED],"id":7}'],
    ['a private key', `bad key ${pem('BEGIN')}\n${secret}\n${pem('END')} given`, 'bad key [REDACTED] given'],
    ['a truncated private key', `bad key ${pem('BEGIN')}\n${secret}`, 'bad key [REDACTED]'],
    ['a JWT', `expired: ${jwt}.${secret}`, 'expired: [REDACTED]'],
    ...['ep_live_', 'ept_live_', 'ept_test_', 'ep_scim_', 'ep_arena_', 'ep_mobile_', 'sk-', 'sk-ant-', 'sk_live_', 'rk_live_', 'whsec_', 'ghp_', 'github_pat_', 'glpat-', 'AIza', 'xoxb-', 'npm_']
      .map((prefix) => [`a ${prefix} token`, `unknown key ${prefix}${secret} given`, 'unknown key [REDACTED] given']),
  ])('redacts %s in an error and in any other text', (_label, text, expected) => {
    const line = logError(text, { err: new Error(text, { cause: text }), detail: text });

    expect([line.msg, line.err.message, line.err.cause, line.detail]).toEqual([expected, expected, expected, expected]);
    expect(lastLine()).not.toContain(secret);
  });

  it.each([
    'EP_COMMIT_SIGNING_KEY must be a base64-encoded 32-byte Ed25519 seed',
    'privateKey is required',
    'JWT token: malformed',
    'WRITE_DISCIPLINE_VIOLATION: Direct insert() on trust table "receipts" is forbidden.',
    'invalid input syntax for type uuid: "4f0c2a1e-9b7d-4c1a-8e55-0a7be1c4d2f9"',
    `receipt ep_rcpt_${'9f8e7d6c'.repeat(4)} not found`,
    'at verify (/var/task/lib/operator-token.ts:81:5)',
    'at get (file:///var/task/node_modules/@supabase/postgrest-js/dist/index.mjs:210:7)',
  ])('leaves ordinary text alone: %s', (text) => {
    expect(logError('failed', new Error(text)).message).toBe(text);
  });

  it.each(['"', 'token', 'a://', 'http://a:', 'eyJaaaaaaaaaa', pem('BEGIN')])(
    'stays linear on hostile text built from %s',
    (unit) => {
      const start = performance.now();
      logError('failed', { detail: unit.repeat(500_000 / unit.length) });
      // Linear takes tens of milliseconds; quadratic takes minutes.
      expect(performance.now() - start).toBeLessThan(5_000);
    },
  );
});
