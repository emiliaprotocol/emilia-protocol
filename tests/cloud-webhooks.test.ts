import { describe, it, expect, vi, beforeEach } from 'vitest';
import crypto from 'crypto';

const TRANSITION_AAAA = vi.hoisted((): Record<string, string> => ({
  'unspecified.attacker.test': '::',
  'nat64-private.attacker.test': '64:ff9b::a00:1',
  'nat64-loopback.attacker.test': '64:ff9b::7f00:1',
  'nat64-metadata.attacker.test': '64:ff9b::a9fe:a9fe',
  'nat64-local-use.attacker.test': '64:ff9b:1::a00:1',
  'sixtofour.attacker.test': '2002:7f00:1::',
  'v4compat.attacker.test': '::127.0.0.1',
  'teredo.attacker.test': '2001:0:4136:e378:8000:63bf:3fff:fdd2',
}));

// Mock @/lib/supabase before importing the module under test
vi.mock('@/lib/supabase', () => ({
  getServiceClient: vi.fn(),
}));

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn(async (hostname) => {
    if (hostname === 'metadata.example') {
      return [{ address: '169.254.169.254', family: 4 }];
    }
    if (hostname === 'localhost') {
      return [{ address: '127.0.0.1', family: 4 }];
    }
    // Attacker-controlled names whose AAAA answer is an IPv6 transition or
    // unspecified address, as getaddrinfo reports them (GHSA-c6v8-gfwf-wcgh).
    if (TRANSITION_AAAA[hostname]) {
      return [{ address: TRANSITION_AAAA[hostname], family: 6 }];
    }
    return [{ address: '93.184.216.34', family: 4 }];
  }),
}));

// Delivery now uses node:https with a PINNED lookup (DNS-rebinding TOCTOU fix),
// not global fetch. Mock https.request so tests drive the outbound response and
// can assert the connection is pinned to the pre-validated address.
const _https = {
  // { status, body } to resolve with, or { error } to emit a request error.
  response: { status: 200, body: 'OK' },
  error: null,
  lastOptions: null,
  lastBody: '',
};
function setHttpsResponse(status, body = '') { _https.response = { status, body }; _https.error = null; }
function setHttpsError(message) { _https.error = new Error(message); }
function resetHttps() { _https.response = { status: 200, body: 'OK' }; _https.error = null; _https.lastOptions = null; _https.lastBody = ''; }

vi.mock('node:https', () => ({
  default: {
    request(options, cb) {
      _https.lastOptions = options;
      const listeners = {};
      const req = {
        on(evt, fn) { listeners[evt] = fn; return req; },
        write(chunk) { _https.lastBody += chunk; },
        end() {
          if (_https.error) {
            queueMicrotask(() => listeners.error && listeners.error(_https.error));
            return;
          }
          // Simulate a response stream.
          const resListeners = {};
          const res = {
            statusCode: _https.response.status,
            on(evt, fn) { resListeners[evt] = fn; return res; },
            destroy() {},
          };
          queueMicrotask(() => {
            cb(res);
            if (_https.response.body) resListeners.data && resListeners.data(Buffer.from(_https.response.body));
            resListeners.end && resListeners.end();
          });
        },
        destroy() {},
      };
      return req;
    },
  },
}));

import {
  registerEndpoint,
  disableEndpoint,
  computeSignature,
  deliverWebhook,
  deliverTenantEvent,
} from '../lib/cloud/webhooks.js';
import { getServiceClient } from '@/lib/supabase';

// ── Mock builder helpers ──────────────────────────────────────────────────────

function makeChain(resolved) {
  const chain = {
    select: vi.fn().mockReturnThis(),
    insert: vi.fn().mockReturnThis(),
    update: vi.fn().mockReturnThis(),
    eq: vi.fn().mockReturnThis(),
    is: vi.fn().mockReturnThis(),
    in: vi.fn().mockReturnThis(),
    lte: vi.fn().mockReturnThis(),
    order: vi.fn().mockReturnThis(),
    limit: vi.fn().mockReturnThis(),
    single: vi.fn().mockResolvedValue(resolved),
    maybeSingle: vi.fn().mockResolvedValue(resolved),
    then: (resolve, reject) => Promise.resolve(resolved).then(resolve, reject),
  };
  return chain;
}

function makeSupabase(tableMap, defaultResolved = { data: null, error: null }) {
  return {
    from: vi.fn((table) => {
      const entry = tableMap[table];
      if (entry === undefined) return makeChain(defaultResolved);
      if (typeof entry.select === 'function') return entry;
      return makeChain(entry);
    }),
  };
}

// ── Fixtures ─────────────────────────────────────────────────────────────────

const ENDPOINT = {
  endpoint_id: 'ep-1',
  tenant_id: 'tenant-1',
  url: 'https://example.com/webhook',
  secret: 'mysecret',
  events: ['receipt.created'],
  status: 'active',
  failure_count: 0,
};

const DELIVERY = {
  delivery_id: 'del-1',
  endpoint_id: 'ep-1',
  event_type: 'receipt.created',
  payload: { id: 'evt-1', type: 'receipt.created' },
  attempts: 1,
  next_retry_at: '2026-12-30T12:05:00.000Z',
  status: 'pending',
};

describe('deliverTenantEvent', () => {
  beforeEach(() => vi.clearAllMocks());

  it('does not claim a notification was queued when no endpoint subscribes', async () => {
    const chain = makeChain({ data: [{ endpoint_id: 'ep-1', events: ['receipt.created'] }], error: null });
    getServiceClient.mockReturnValue({ from: vi.fn(() => chain) });

    const result = await deliverTenantEvent(
      'tenant-1',
      'signoff.challenge.notification_requested',
      { challenge_id: 'challenge-1' },
    );

    expect(result.status).toBe(409);
    expect(result.error).toMatch(/No active webhook endpoint/i);
  });
});

// ── computeSignature ──────────────────────────────────────────────────────────

describe('computeSignature', () => {
  it('returns a hex string', () => {
    const sig = computeSignature('secret', 1234567890, { foo: 'bar' });
    expect(sig).toMatch(/^[0-9a-f]{64}$/);
  });

  it('produces deterministic output for same inputs', () => {
    const payload = { event: 'test', id: '1' };
    const sig1 = computeSignature('secret', 1000, payload);
    const sig2 = computeSignature('secret', 1000, payload);
    expect(sig1).toBe(sig2);
  });

  it('produces different signatures for different timestamps', () => {
    const payload = { event: 'test' };
    const sig1 = computeSignature('secret', 1000, payload);
    const sig2 = computeSignature('secret', 2000, payload);
    expect(sig1).not.toBe(sig2);
  });

  it('produces different signatures for different secrets', () => {
    const payload = { event: 'test' };
    const sig1 = computeSignature('secret1', 1000, payload);
    const sig2 = computeSignature('secret2', 1000, payload);
    expect(sig1).not.toBe(sig2);
  });

  it('produces different signatures for different payloads', () => {
    const sig1 = computeSignature('secret', 1000, { a: 1 });
    const sig2 = computeSignature('secret', 1000, { a: 2 });
    expect(sig1).not.toBe(sig2);
  });

  it('matches manually computed HMAC-SHA256', () => {
    const secret = 'mysecret';
    const timestamp = 1700000000;
    const payload = { event: 'test.event' };
    const message = `${timestamp}.${JSON.stringify(payload)}`;
    const expected = crypto.createHmac('sha256', secret).update(message).digest('hex');
    expect(computeSignature(secret, timestamp, payload)).toBe(expected);
  });
});

// ── registerEndpoint ──────────────────────────────────────────────────────────

describe('registerEndpoint', () => {
  beforeEach(() => vi.clearAllMocks());

  it('registers a valid endpoint and returns secret', async () => {
    const endpointRow = { ...ENDPOINT };
    const chain = makeChain({ data: endpointRow, error: null });
    const supabase = { from: vi.fn(() => chain) };
    getServiceClient.mockReturnValue(supabase);

    const result = await registerEndpoint('tenant-1', 'https://example.com/hook', ['receipt.created']);
    expect(result.endpoint).toEqual(endpointRow);
    expect(result.secret).toMatch(/^whsec_/);
  });

  it('returns 422 for localhost URL (SSRF protection)', async () => {
    getServiceClient.mockReturnValue({ from: vi.fn() });

    const result = await registerEndpoint('tenant-1', 'http://localhost/hook', []);
    expect(result.status).toBe(422);
    expect(result.error).toMatch(/private|internal/i);
  });

  it('returns 422 for private IP 10.x.x.x', async () => {
    const result = await registerEndpoint('tenant-1', 'http://10.0.0.1/hook', []);
    expect(result.status).toBe(422);
  });

  it('returns 422 for private IP 192.168.x.x', async () => {
    const result = await registerEndpoint('tenant-1', 'http://192.168.1.1/hook', []);
    expect(result.status).toBe(422);
  });

  it('returns 422 for 172.16.x.x private range', async () => {
    const result = await registerEndpoint('tenant-1', 'http://172.16.0.1/hook', []);
    expect(result.status).toBe(422);
  });

  it('returns 422 for IPv6 unique-local fd00::/8', async () => {
    const result = await registerEndpoint('tenant-1', 'https://[fd00::1]/hook', []);
    expect(result.status).toBe(422);
    expect(result.error).toMatch(/private|internal/i);
  });

  // GHSA-c6v8-gfwf-wcgh: the deny-list guard refused ::ffff:x.x.x.x but not the
  // other IPv6 forms that reach an IPv4 target or the local host.
  it.each(Object.keys(TRANSITION_AAAA))('returns 422 when %s answers AAAA with a transition/unspecified address', async (host) => {
    const result = await registerEndpoint('tenant-1', `https://${host}/hook`, []);
    expect(result.status).toBe(422);
    expect(result.error).toMatch(/must not resolve to a private or internal address/);
  });

  it.each([
    'https://[::]/hook',
    'https://[64:ff9b::10.0.0.1]:8443/api/admin',
    'https://[64:ff9b::169.254.169.254]/hook',
    'https://[2002:7f00:1::]/hook',
    'https://[::10.0.0.1]/hook',
    'https://[::ffff:127.0.0.1]/hook',
  ])('returns 422 for transition IPv6 literal %s at the literal-host guard', async (url) => {
    const result = await registerEndpoint('tenant-1', url, []);
    expect(result.status).toBe(422);
    expect(result.error).toMatch(/must not target private or internal addresses/);
  });

  it('returns 422 for .internal hostname', async () => {
    const result = await registerEndpoint('tenant-1', 'http://myservice.internal/hook', []);
    expect(result.status).toBe(422);
  });

  it('returns 422 for .local hostname', async () => {
    const result = await registerEndpoint('tenant-1', 'http://myhost.local/hook', []);
    expect(result.status).toBe(422);
  });

  it('returns 422 when a public-looking hostname resolves to metadata/private IP', async () => {
    const result = await registerEndpoint('tenant-1', 'https://metadata.example/hook', []);
    expect(result.status).toBe(422);
    expect(result.error).toMatch(/resolve|private|internal/i);
  });

  it('returns 422 for non-http(s) protocol', async () => {
    const result = await registerEndpoint('tenant-1', 'ftp://example.com/hook', []);
    expect(result.status).toBe(422);
  });

  it('returns 422 for public http webhook URL', async () => {
    const result = await registerEndpoint('tenant-1', 'http://example.com/hook', []);
    expect(result.status).toBe(422);
    expect(result.error).toMatch(/https protocol/i);
  });

  it('returns 422 for invalid URL', async () => {
    const result = await registerEndpoint('tenant-1', 'not-a-url', []);
    expect(result.status).toBe(422);
  });

  it('returns 500 on DB error', async () => {
    const chain = makeChain({ data: null, error: { message: 'db error' } });
    const supabase = { from: vi.fn(() => chain) };
    getServiceClient.mockReturnValue(supabase);

    const result = await registerEndpoint('tenant-1', 'https://example.com/hook', []);
    expect(result.status).toBe(500);
  });

  it('generates unique secrets on each call', async () => {
    const chain1 = makeChain({ data: ENDPOINT, error: null });
    const chain2 = makeChain({ data: ENDPOINT, error: null });

    getServiceClient.mockReturnValueOnce({ from: vi.fn(() => chain1) });
    getServiceClient.mockReturnValueOnce({ from: vi.fn(() => chain2) });

    const r1 = await registerEndpoint('tenant-1', 'https://example.com/hook', []);
    const r2 = await registerEndpoint('tenant-1', 'https://example.com/hook', []);
    expect(r1.secret).not.toBe(r2.secret);
  });
});

// ── disableEndpoint ───────────────────────────────────────────────────────────

describe('disableEndpoint', () => {
  beforeEach(() => vi.clearAllMocks());

  it('returns success: true on success', async () => {
    const chain = makeChain({ data: {}, error: null });
    const supabase = { from: vi.fn(() => chain) };
    getServiceClient.mockReturnValue(supabase);

    const result = await disableEndpoint('ep-1');
    expect(result.success).toBe(true);
  });

  it('returns 500 on DB error', async () => {
    const chain = makeChain({ data: null, error: { message: 'db error' } });
    const supabase = { from: vi.fn(() => chain) };
    getServiceClient.mockReturnValue(supabase);

    const result = await disableEndpoint('ep-1');
    expect(result.status).toBe(500);
    expect(result.error).toMatch(/Failed to disable/i);
  });
});

// ── deliverWebhook ────────────────────────────────────────────────────────────

describe('deliverWebhook', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetHttps();
  });

  it('returns 404 when endpoint is not found', async () => {
    const epChain = makeChain({ data: null, error: null });
    const supabase = { from: vi.fn(() => epChain) };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-missing', 'receipt.created', {});
    expect(result.status).toBe(404);
  });

  it('returns 422 when endpoint is not active', async () => {
    const epChain = makeChain({ data: { ...ENDPOINT, status: 'disabled' }, error: null });
    const supabase = { from: vi.fn(() => epChain) };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-1', 'receipt.created', {});
    expect(result.status).toBe(422);
    expect(result.error).toMatch(/not active/i);
  });

  it('returns 500 when delivery record cannot be created', async () => {
    const epChain = makeChain({ data: ENDPOINT, error: null });
    const deliveryChain = makeChain({ data: null, error: { message: 'insert failed' } });

    const supabase = {
      from: vi.fn((table) => {
        if (table === 'webhook_endpoints') return epChain;
        if (table === 'webhook_deliveries') return deliveryChain;
        return makeChain({ data: null, error: null });
      }),
    };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-1', 'receipt.created', {});
    expect(result.status).toBe(500);
  });

  it('delivers successfully and marks delivery as delivered', async () => {
    const updatedDelivery = { ...DELIVERY, status: 'delivered', attempts: 1 };

    setHttpsResponse(200, 'OK');

    const epChain = makeChain({ data: ENDPOINT, error: null });
    const deliveryInsertChain = makeChain({ data: DELIVERY, error: null });
    const deliveryUpdateChain = makeChain({ data: updatedDelivery, error: null });
    const endpointUpdateChain = makeChain({ data: {}, error: null });

    let deliveryCallCount = 0;
    let endpointCallCount = 0;
    const supabase = {
      from: vi.fn((table) => {
        if (table === 'webhook_endpoints') {
          endpointCallCount++;
          // First call = fetch endpoint, second call = update success stats
          if (endpointCallCount === 1) return epChain;
          return endpointUpdateChain;
        }
        if (table === 'webhook_deliveries') {
          deliveryCallCount++;
          if (deliveryCallCount === 1) return deliveryInsertChain;
          return deliveryUpdateChain;
        }
        return makeChain({ data: null, error: null });
      }),
    };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-1', 'receipt.created', { id: 'evt-1' });
    expect(result.delivery).toBeDefined();
    expect(result.delivery.status).toBe('delivered');
    // The connection must be pinned to the pre-validated public IP, not left to
    // an independent re-resolution (DNS-rebinding TOCTOU defense).
    expect(_https.lastOptions.hostname).toBe('example.com');
    expect(typeof _https.lastOptions.lookup).toBe('function');
    await new Promise((res) => _https.lastOptions.lookup('example.com', {}, (_e, addr) => {
      expect(addr).toBe('93.184.216.34');
      res();
    }));
    // Node >= 20 (autoSelectFamily) asks for { all: true } and needs an array.
    await new Promise((res) => _https.lastOptions.lookup('example.com', { all: true }, (_e, addrs) => {
      expect(addrs).toEqual([{ address: '93.184.216.34', family: 4 }]);
      res();
    }));
  });

  it('sets status to retrying on HTTP failure', async () => {
    const retriedDelivery = { ...DELIVERY, status: 'retrying', attempts: 1 };

    setHttpsResponse(500, 'Server Error');

    const epChain = makeChain({ data: ENDPOINT, error: null });
    const deliveryInsertChain = makeChain({ data: DELIVERY, error: null });
    const deliveryUpdateChain = makeChain({ data: retriedDelivery, error: null });

    let deliveryCallCount = 0;
    const supabase = {
      from: vi.fn((table) => {
        if (table === 'webhook_endpoints') return epChain;
        if (table === 'webhook_deliveries') {
          deliveryCallCount++;
          if (deliveryCallCount === 1) return deliveryInsertChain;
          return deliveryUpdateChain;
        }
        return makeChain({ data: null, error: null });
      }),
    };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-1', 'receipt.created', { id: 'evt-1' });
    expect(result.delivery.status).toBe('retrying');
  });

  it('sets status to failed after max retries exhausted', async () => {
    const failedDelivery = { ...DELIVERY, status: 'failed', attempts: 6 };

    setHttpsResponse(503, 'Unavailable');

    // The sixth attempt is the last: the first one and one after each interval.
    const exhaustedDelivery = { ...DELIVERY, attempts: 6 };
    const epChain = makeChain({ data: ENDPOINT, error: null });
    const deliveryInsertChain = makeChain({ data: exhaustedDelivery, error: null });
    const deliveryUpdateChain = makeChain({ data: failedDelivery, error: null });

    let deliveryCallCount = 0;
    const supabase = {
      from: vi.fn((table) => {
        if (table === 'webhook_endpoints') return epChain;
        if (table === 'webhook_deliveries') {
          deliveryCallCount++;
          if (deliveryCallCount === 1) return deliveryInsertChain;
          return deliveryUpdateChain;
        }
        return makeChain({ data: null, error: null });
      }),
    };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-1', 'receipt.created', { id: 'evt-1' });
    expect(result.delivery.status).toBe('failed');
    expect(deliveryUpdateChain.update).toHaveBeenCalledWith(
      expect.objectContaining({ status: 'failed', next_retry_at: null }),
    );
  });

  it('handles a network error', async () => {
    const retriedDelivery = { ...DELIVERY, status: 'retrying', attempts: 1 };

    setHttpsError('connect ECONNREFUSED');

    const epChain = makeChain({ data: ENDPOINT, error: null });
    const deliveryInsertChain = makeChain({ data: DELIVERY, error: null });
    const deliveryUpdateChain = makeChain({ data: retriedDelivery, error: null });

    let deliveryCallCount = 0;
    const supabase = {
      from: vi.fn((table) => {
        if (table === 'webhook_endpoints') return epChain;
        if (table === 'webhook_deliveries') {
          deliveryCallCount++;
          if (deliveryCallCount === 1) return deliveryInsertChain;
          return deliveryUpdateChain;
        }
        return makeChain({ data: null, error: null });
      }),
    };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-1', 'receipt.created', { id: 'evt-1' });
    expect(result.delivery).toBeDefined();
    expect(deliveryUpdateChain.update).toHaveBeenCalledWith(
      expect.objectContaining({ status: 'retrying', response_status: null, response_body: 'connect ECONNREFUSED' }),
    );
  });

  it('sends correct headers including X-EP-Signature', async () => {
    // Delivery goes through the pinned-address node:https path, so assert on the
    // headers handed to https.request (captured by the _https mock), not fetch.
    setHttpsResponse(200, 'OK');

    const updatedDelivery = { ...DELIVERY, status: 'delivered', attempts: 1 };
    const epChain = makeChain({ data: ENDPOINT, error: null });
    const deliveryInsertChain = makeChain({ data: DELIVERY, error: null });
    const deliveryUpdateChain = makeChain({ data: updatedDelivery, error: null });

    let deliveryCallCount = 0;
    let endpointCallCount = 0;
    const supabase = {
      from: vi.fn((table) => {
        if (table === 'webhook_endpoints') {
          endpointCallCount++;
          if (endpointCallCount === 1) return epChain;
          return makeChain({ data: {}, error: null });
        }
        if (table === 'webhook_deliveries') {
          deliveryCallCount++;
          if (deliveryCallCount === 1) return deliveryInsertChain;
          return deliveryUpdateChain;
        }
        return makeChain({ data: null, error: null });
      }),
    };
    getServiceClient.mockReturnValue(supabase);

    await deliverWebhook('ep-1', 'receipt.created', { id: 'evt-1' });

    const capturedHeaders = _https.lastOptions?.headers || {};
    expect(capturedHeaders['X-EP-Signature']).toBeDefined();
    expect(capturedHeaders['X-EP-Timestamp']).toBeDefined();
    expect(capturedHeaders['X-EP-Event']).toBe('receipt.created');
    expect(capturedHeaders['Content-Type']).toBe('application/json');
  });

  it('blocks SSRF at delivery time for private URL', async () => {
    // Endpoint has a private URL (bypassed registration somehow)
    const privateEndpoint = { ...ENDPOINT, url: 'http://127.0.0.1/internal' };
    const retriedDelivery = { ...DELIVERY, status: 'retrying', attempts: 1 };

    const epChain = makeChain({ data: privateEndpoint, error: null });
    const deliveryInsertChain = makeChain({ data: DELIVERY, error: null });
    const deliveryUpdateChain = makeChain({ data: retriedDelivery, error: null });

    let deliveryCallCount = 0;
    const supabase = {
      from: vi.fn((table) => {
        if (table === 'webhook_endpoints') return epChain;
        if (table === 'webhook_deliveries') {
          deliveryCallCount++;
          if (deliveryCallCount === 1) return deliveryInsertChain;
          return deliveryUpdateChain;
        }
        return makeChain({ data: null, error: null });
      }),
    };
    getServiceClient.mockReturnValue(supabase);

    const result = await deliverWebhook('ep-1', 'receipt.created', {});
    expect(_https.lastOptions).toBeNull(); // no request was made
    expect(result.delivery).toBeDefined();
    expect(deliveryUpdateChain.update).toHaveBeenCalledWith(
      expect.objectContaining({ status: 'retrying', response_body: expect.stringContaining('SSRF blocked') }),
    );
  });
});

// The scheduled retries are covered by tests/cloud-webhook-retry.test.ts.
