// SPDX-License-Identifier: Apache-2.0
//
// The scheduled job that sends failed webhook deliveries again.
//
// The receiver is a real HTTP server, so slow, silent and broken answers are
// real ones. Only TLS is left out; tests/pinned-lookup-connect.test.ts covers
// the pinned connection. The tables apply the filters of every query, so a
// conditional update finds its row or does not, as in Postgres. The clock is
// fake: a test moves it on, and nothing waits for real minutes.

import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const db = vi.hoisted(() => ({ connect: (): any => { throw new Error('not connected'); } }));

vi.mock('@/lib/supabase', () => ({ getServiceClient: () => db.connect() }));
vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => db.connect() }));
vi.mock('@/lib/cloud/auth', () => ({
  authenticateCloudRequest: async () => ({ tenantId: 'tenant-1', permissions: ['read'] }),
}));
vi.mock('@/lib/logger', () => ({
  logger: { warn: vi.fn(), error: vi.fn(), info: vi.fn(), debug: vi.fn() },
}));
vi.mock('node:dns/promises', () => ({
  lookup: async () => [{ address: '93.184.216.34', family: 4 }],
}));
vi.mock('node:https', () => ({
  default: {
    request: ({ port, path, method, headers }: any, onResponse: any) =>
      http.request({ host: '127.0.0.1', port, path, method, headers }, onResponse),
  },
}));

const { deliverWebhook, retryFailedDeliveries } = await import('../lib/cloud/webhooks.js');
const { GET: runJob } = await import('../app/api/cron/webhook-retry/route.js');
const { GET: listDeliveries } = await import('../app/api/cloud/webhooks/[endpointId]/deliveries/route.js');

const EVENT = 'signoff.challenge.notification_requested';
const SECRET = 'whsec_test';
const MINUTE = 60;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

// ── Tables ───────────────────────────────────────────────────────────────────

type Row = Record<string, any>;
const tables: Record<string, Row[]> = { webhook_endpoints: [], webhook_deliveries: [] };
/** Which queries the database refuses, by table, change and the rows it would touch. */
let refuses: (table: string, change: Row | null, rows: Row[]) => boolean = () => false;

/** A process with a database connection. Once dead, it asks and learns nothing more. */
interface Sender { dead: boolean, diesAfter?: (table: string, change: Row | null) => boolean }

function connect(sender: Sender = { dead: false }): any {
  return { from: (table: string) => query(table, sender) };
}

function query(table: string, sender: Sender): any {
  const filters: Array<(row: Row) => boolean> = [];
  let change: Row | null = null;
  let inserts = false;
  let single = false;
  let sortBy: { column: string, sign: number } | null = null;
  let max = Infinity;

  async function run(): Promise<any> {
    await new Promise((resolve) => { setImmediate(resolve); }); // others get their turn
    if (sender.dead) return new Promise(() => {});
    let rows = tables[table].filter((row) => filters.every((matches) => matches(row)));
    if (sortBy) {
      const { column, sign } = sortBy;
      rows.sort((a, b) => (a[column] < b[column] ? -sign : sign));
    }
    rows = rows.slice(0, max);
    if (refuses(table, change, rows)) return { data: null, count: null, error: { message: 'connection refused' } };
    if (inserts) {
      rows = [{
        delivery_id: crypto.randomUUID(), status: 'pending', response_status: null,
        response_body: null, created_at: new Date().toISOString(), delivered_at: null, ...change,
      }];
      tables[table].push(...rows);
    } else if (change) rows.forEach((row) => Object.assign(row, change));
    if (sender.diesAfter?.(table, change)) sender.dead = true;
    if (sender.dead) return new Promise(() => {});
    const data = structuredClone(rows);
    return { data: single ? data[0] ?? null : data, count: data.length, error: null };
  }

  const where = (matches: (row: Row) => boolean) => { filters.push(matches); return builder; };
  const builder: any = {
    select: () => builder,
    insert: (row: Row) => { change = row; inserts = true; return builder; },
    update: (row: Row) => { change = row; return builder; },
    eq: (column: string, value: unknown) => where((row) => row[column] === value),
    neq: (column: string, value: unknown) => where((row) => row[column] !== value),
    in: (column: string, values: unknown[]) => where((row) => values.includes(row[column])),
    not: (column: string, _in: string, list: string) => {
      const left = new Set(list.slice(1, -1).split(','));
      return where((row) => !left.has(row[column]));
    },
    gt: (column: string, value: string) => where((row) => row[column] !== null && row[column] > value),
    lt: (column: string, value: string) => where((row) => row[column] !== null && row[column] < value),
    lte: (column: string, value: string) => where((row) => row[column] !== null && row[column] <= value),
    order: (column: string, { ascending = true } = {}) => { sortBy = { column, sign: ascending ? 1 : -1 }; return builder; },
    limit: (count: number) => { max = count; return builder; },
    single: () => { single = true; return builder; },
    maybeSingle: () => { single = true; return builder; },
    then: (resolve: any, reject: any) => run().then(resolve, reject),
  };
  return builder;
}

// ── Receiver ─────────────────────────────────────────────────────────────────

type Answer = (res: http.ServerResponse) => void;
const accept: Answer = (res) => { res.end('OK'); };
const refuse: Answer = (res) => { res.statusCode = 500; res.end('down'); };
const silence: Answer = () => {};
const after = (seconds: number, answer: Answer): Answer => (res) => { setTimeout(() => answer(res), seconds * 1000); };

let receiver: http.Server;
let received: Array<{ path: string, headers: http.IncomingHttpHeaders, body: string, at: number }> = [];
let answers: Record<string, Answer> = {};

beforeAll(async () => {
  receiver = http.createServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      received.push({ path: req.url!, headers: req.headers, body, at: Date.now() });
      const answer = new Map(Object.entries(answers)).get(req.url!);
      (typeof answer === 'function' ? answer : accept)(res);
    });
  });
  await new Promise<void>((resolve) => { receiver.listen(0, '127.0.0.1', resolve); });
});
afterAll(() => { receiver.close(); });

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'], now: new Date('2026-12-30T12:00:00Z') });
  tables.webhook_endpoints.length = 0;
  tables.webhook_deliveries.length = 0;
  refuses = () => false;
  received = [];
  answers = {};
  db.connect = () => connect();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  receiver.closeAllConnections();
});

// ── Steps ────────────────────────────────────────────────────────────────────

const elapse = (seconds: number) => vi.advanceTimersByTimeAsync(seconds * 1000);
const now = () => new Date().toISOString();
const inSeconds = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString();

async function until(condition: () => boolean): Promise<void> {
  while (!condition()) await new Promise((resolve) => { setImmediate(resolve); });
}

function endpoint(id = 'ep-1', path = '/hook'): Row {
  const row = {
    endpoint_id: id, tenant_id: 'tenant-1', secret: SECRET, events: ['*'], status: 'active', failure_count: 0,
    created_at: inSeconds(-30 * DAY), last_success_at: null,
    url: `https://receiver.example:${(receiver.address() as AddressInfo).port}${path}`,
  };
  tables.webhook_endpoints.push(row);
  return row;
}

/** A delivery whose first attempt was refused, and whose first retry is due now. */
async function dueDelivery(to: Row, count = 1): Promise<Row[]> {
  const path = new URL(to.url).pathname;
  const usual = answers[path];
  answers[path] = refuse;
  const rows: Row[] = [];
  for (let i = 0; i < count; i++) {
    const { delivery } = await deliverWebhook(to.endpoint_id, EVENT, { challenge_id: `c-${i}` });
    rows.push(tables.webhook_deliveries.find((row) => row.delivery_id === delivery.delivery_id)!);
  }
  await elapse(MINUTE);
  received = [];
  if (usual) answers[path] = usual;
  else delete answers[path];
  return rows;
}

/** Time passes, with a run of the job every five minutes. */
async function passes(seconds: number): Promise<void> {
  for (let done = 0; done < seconds; done += 5 * MINUTE) {
    await elapse(5 * MINUTE);
    await retryFailedDeliveries();
  }
}

/** Starts a run of the job in a process of its own. */
function startRun(sender: Sender = { dead: false }) {
  db.connect = () => connect(sender);
  const result = retryFailedDeliveries();
  db.connect = () => connect();
  return { sender, result };
}

// ── The job ──────────────────────────────────────────────────────────────────

describe('retryFailedDeliveries', () => {
  it('sends a failed delivery again once it is due, with the same id and a fresh signature', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    const { delivery } = await deliverWebhook('ep-1', EVENT, { challenge_id: 'c-1' });
    expect(delivery).toMatchObject({ status: 'retrying', attempts: 1, response_status: 500, next_retry_at: inSeconds(MINUTE) });

    answers['/hook'] = accept;
    await elapse(MINUTE - 1);
    expect(await retryFailedDeliveries()).toEqual({ processed: 0, succeeded: 0, failed: 0, expired: 0 });
    expect(received).toHaveLength(1);

    await elapse(1);
    expect(await retryFailedDeliveries()).toEqual({ processed: 1, succeeded: 1, failed: 0, expired: 0 });

    const [first, second] = received;
    expect(received).toHaveLength(2);
    expect(second.headers['x-ep-delivery']).toBe(first.headers['x-ep-delivery']);
    expect(second.headers['x-ep-delivery']).toBe(delivery.delivery_id);
    expect(second.headers['x-ep-event']).toBe(EVENT);
    expect(second.body).toBe(first.body);
    for (const request of received) {
      const timestamp = request.headers['x-ep-timestamp'];
      expect(Number(timestamp)).toBe(Math.floor(request.at / 1000));
      expect(request.headers['x-ep-signature'])
        .toBe(crypto.createHmac('sha256', SECRET).update(`${timestamp}.${request.body}`).digest('hex'));
    }
    expect(tables.webhook_deliveries).toEqual([expect.objectContaining({
      status: 'delivered', attempts: 2, response_status: 200, next_retry_at: null, delivered_at: now(),
    })]);
    expect(to.failure_count).toBe(0);
    expect(vi.getTimerCount()).toBe(0); // no deadline is left running

    await elapse(HOUR);
    await retryFailedDeliveries();
    expect(received).toHaveLength(2);
  });

  it('sends each delivery once when two runs start at the same time', async () => {
    await dueDelivery(endpoint(), 3);

    const runs = [startRun(), startRun()];
    const results = await Promise.all(runs.map((run) => run.result));

    expect(received).toHaveLength(3);
    expect(new Set(received.map((request) => request.headers['x-ep-delivery'])).size).toBe(3);
    expect(results[0].processed + results[1].processed).toBe(3);
    expect(tables.webhook_deliveries.map((row) => [row.status, row.attempts]))
      .toEqual([['delivered', 2], ['delivered', 2], ['delivered', 2]]);
  });

  it('sends a delivery again after a run that died while the request was under way', async () => {
    const [row] = await dueDelivery(endpoint());
    answers['/hook'] = silence;
    const died = startRun();
    await until(() => received.length === 1);
    died.sender.dead = true;

    // It is claimed, so nobody sends it while the dead run could still be at work.
    answers['/hook'] = accept;
    await retryFailedDeliveries();
    expect(received).toHaveLength(1);
    expect(row).toMatchObject({ status: 'retrying', attempts: 2 });

    vi.setSystemTime(Date.now() + 5 * MINUTE * 1000);
    await retryFailedDeliveries();
    expect(received).toHaveLength(2);
    expect(received[1].headers['x-ep-delivery']).toBe(received[0].headers['x-ep-delivery']);
    expect(row).toMatchObject({ status: 'delivered', attempts: 3 });
  });

  it('ends after six attempts even when every run dies', async () => {
    const [row] = await dueDelivery(endpoint());
    answers['/hook'] = silence;
    for (let sent = 1; sent <= 5; sent++) {
      const died = startRun();
      await until(() => received.length === sent);
      died.sender.dead = true;
      vi.setSystemTime(Date.now() + 5 * MINUTE * 1000);
    }
    expect(row).toMatchObject({ status: 'retrying', attempts: 6 });

    expect(await retryFailedDeliveries()).toMatchObject({ processed: 1, failed: 1 });
    expect(received).toHaveLength(5);
    expect(row).toMatchObject({ status: 'failed', attempts: 6, next_retry_at: null });
  });

  it('sends a delivery whose run died before it could send', async () => {
    const [row] = await dueDelivery(endpoint());
    startRun({ dead: false, diesAfter: (table, change) => table === 'webhook_deliveries' && change?.attempts === 2 });
    await until(() => row.attempts === 2);
    expect(received).toHaveLength(0);

    await elapse(5 * MINUTE);
    await retryFailedDeliveries();
    expect(received).toHaveLength(1);
    expect(row).toMatchObject({ status: 'delivered', attempts: 3 });
  });

  it('takes over a first attempt whose sender died', async () => {
    endpoint();
    db.connect = () => connect({ dead: false, diesAfter: (table) => table === 'webhook_deliveries' });
    void deliverWebhook('ep-1', EVENT, { challenge_id: 'c-1' });
    await until(() => tables.webhook_deliveries.length === 1);
    db.connect = () => connect();
    const [row] = tables.webhook_deliveries;
    expect(row).toMatchObject({ status: 'pending', attempts: 1 });

    await retryFailedDeliveries();
    expect(received).toHaveLength(0);
    await elapse(5 * MINUTE);
    answers['/hook'] = after(1, accept);
    const run = startRun();
    await until(() => received.length === 1);
    expect(row).toMatchObject({ status: 'retrying', attempts: 2 });
    await elapse(1);
    await run.result;
    expect(row).toMatchObject({ status: 'delivered', attempts: 2 });
  });

  it('waits for a slow receiver, while nobody sends twice and nobody else waits', async () => {
    const [slow] = await dueDelivery(endpoint('ep-slow', '/slow'));
    const [quick] = await dueDelivery(endpoint('ep-quick', '/quick'));
    answers['/slow'] = after(14, accept);

    const run = startRun();
    await until(() => received.length === 2 && quick.status === 'delivered');
    expect(slow).toMatchObject({ status: 'retrying', attempts: 2 });

    await elapse(10);
    await retryFailedDeliveries();
    expect(received).toHaveLength(2);

    await elapse(4);
    expect(await run.result).toMatchObject({ processed: 2, succeeded: 2, failed: 0 });
    expect(slow).toMatchObject({ status: 'delivered', attempts: 2 });
  });

  it('gives a receiver 15 seconds, also when it only goes on sending', async () => {
    const [silent] = await dueDelivery(endpoint('ep-silent', '/silent'));
    const [dripping] = await dueDelivery(endpoint('ep-dripping', '/dripping'));
    answers['/silent'] = silence;
    // The status has arrived and decides, though the body never ends.
    answers['/dripping'] = (res) => { res.writeHead(200); res.write('.'); };

    const run = startRun();
    await until(() => received.length === 2);
    await elapse(14);
    await new Promise((resolve) => { setImmediate(resolve); });
    expect([silent.next_retry_at, dripping.next_retry_at]).toEqual([inSeconds(5 * MINUTE - 14), inSeconds(5 * MINUTE - 14)]);

    await elapse(1);
    expect(await run.result).toMatchObject({ processed: 2, succeeded: 1, failed: 1 });
    expect(silent).toMatchObject({
      status: 'retrying', attempts: 2, response_status: null, response_body: 'Webhook delivery timed out',
      next_retry_at: inSeconds(5 * MINUTE),
    });
    expect(dripping).toMatchObject({ status: 'delivered', response_status: 200 });
  });

  it.each<[string, Answer]>([
    ['is longer than we read', (res) => { res.end('x'.repeat(100_000)); }],
    ['breaks off', (res) => { res.writeHead(200, { 'content-length': '100' }); res.write('part', () => res.destroy()); }],
  ])('counts a 2xx status when the body %s', async (_case, answer) => {
    const [row] = await dueDelivery(endpoint());
    answers['/hook'] = answer;
    await retryFailedDeliveries();
    expect(row).toMatchObject({ status: 'delivered', attempts: 2, response_status: 200 });
    expect(row.response_body.length).toBeLessThanOrEqual(4096);
  });

  it('counts a receiver that hangs up without an answer as a failed attempt', async () => {
    const [row] = await dueDelivery(endpoint());
    answers['/hook'] = (res) => { res.destroy(); };
    expect(await retryFailedDeliveries()).toMatchObject({ processed: 1, failed: 1 });
    expect(row).toMatchObject({ status: 'retrying', attempts: 2, response_status: null, response_body: 'socket hang up' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('repeats a delivery that never arrives on schedule, then shows the customer that it failed', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    const start = Date.now();
    await deliverWebhook('ep-1', EVENT, { challenge_id: 'c-1' });
    await passes(DAY);

    const minutes = received.map((request) => (request.at - start) / 60_000);
    // Planned 1, 5, 30, 120 and 720 minutes after the attempt before, and sent by
    // the next run of a job that starts every five minutes.
    expect(minutes).toEqual([0, 5, 10, 40, 160, 880]);
    expect(new Set(received.map((request) => request.headers['x-ep-delivery'])).size).toBe(1);
    expect(to).toMatchObject({ failure_count: 6, status: 'active' });

    const response = await listDeliveries(
      new Request('https://cloud.example/api/cloud/webhooks/ep-1/deliveries?status=failed') as any,
      { params: Promise.resolve({ endpointId: 'ep-1' }) },
    );
    expect((await response.json()).deliveries).toEqual([expect.objectContaining({
      status: 'failed', attempts: 6, response_status: 500, response_body: 'down', next_retry_at: null,
    })]);
  });

  it.each<[string, (to: Row) => void]>([
    ['paused', (to) => { to.status = 'paused'; }],
    ['disabled', (to) => { to.status = 'disabled'; }],
    ['deleted', () => { tables.webhook_endpoints.length = 0; }],
  ])('sends nothing to an endpoint that was %s in the meantime', async (_case, switchOff) => {
    const to = endpoint();
    const [row] = await dueDelivery(to);
    switchOff(to);
    expect(await retryFailedDeliveries()).toMatchObject({ processed: 1, succeeded: 0, failed: 1 });
    expect(received).toHaveLength(0);
    expect(row).toMatchObject({ status: 'failed', attempts: 1, next_retry_at: null });
  });

  it('stops sending to an endpoint that is switched off during the run', async () => {
    const to = endpoint();
    await dueDelivery(to, 2);
    answers['/hook'] = (res) => { to.status = 'paused'; accept(res); };
    expect(await retryFailedDeliveries()).toMatchObject({ processed: 2, succeeded: 1, failed: 1 });
    expect(received).toHaveLength(1);
  });

  it.each<[string, number | null]>([
    ['whose last success was five days ago', 5],
    ['that never had a success', null],
  ])('makes all six attempts for each of several deliveries to an endpoint %s', async (_case, days) => {
    const to = endpoint();
    to.last_success_at = days && inSeconds(-days * DAY);
    answers['/hook'] = refuse;
    for (let i = 0; i < 3; i++) await deliverWebhook('ep-1', EVENT, { i });
    await passes(DAY);
    expect(tables.webhook_deliveries.map((row) => [row.status, row.attempts])).toEqual([['failed', 6], ['failed', 6], ['failed', 6]]);
    expect(to).toMatchObject({ status: 'active', failure_count: 18 });
  });

  it('disables an endpoint that stays down for more than a day, and gives up what waits for it', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    for (let hour = 0; hour <= 24; hour++) {
      expect(to.status).toBe('active');
      await deliverWebhook('ep-1', EVENT, { hour });
      await passes(HOUR);
    }
    expect(to.status).toBe('disabled');
    const sent = received.length;
    await passes(DAY);
    expect(received).toHaveLength(sent);
    expect(new Set(tables.webhook_deliveries.map((row) => row.status))).toEqual(new Set(['failed']));
  });

  it('does not disable an endpoint for one failure long after an outage, but for a delivery that never arrives', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    await deliverWebhook('ep-1', EVENT, { n: 1 });
    await deliverWebhook('ep-1', EVENT, { n: 2 });
    await passes(DAY);
    expect(to).toMatchObject({ status: 'active', failure_count: 12 });

    await elapse(2 * DAY);
    const { delivery } = await deliverWebhook('ep-1', EVENT, { n: 3 });
    expect(to).toMatchObject({ status: 'active', failure_count: 13 });
    await passes(DAY);
    expect(to).toMatchObject({ status: 'disabled', failure_count: 18 });
    expect(received.filter((request) => request.headers['x-ep-delivery'] === delivery.delivery_id)).toHaveLength(6);
  });

  it('disables at the last attempt also when the clock of the database is ahead', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    await deliverWebhook('ep-1', EVENT, { n: 1 });
    await deliverWebhook('ep-1', EVENT, { n: 2 });
    await passes(DAY);
    await elapse(DAY);

    const { delivery } = await deliverWebhook('ep-1', EVENT, { n: 3 });
    tables.webhook_deliveries.find((row) => row.delivery_id === delivery.delivery_id)!.created_at = inSeconds(2);
    // Each retry is sent in the minute in which it is due.
    for (const minutes of [1, 5, 30, 120, 720]) {
      expect(to.status).toBe('active');
      await elapse(minutes * MINUTE);
      await retryFailedDeliveries();
    }
    expect(to.status).toBe('disabled');
  });

  it('disables an endpoint whose deliveries are held up for so long that none gets a last attempt', async () => {
    const to = endpoint();
    to.failure_count = 9;
    const held = (id: string, hoursAgo: number): Row => ({
      delivery_id: id, endpoint_id: 'ep-1', event_type: EVENT, payload: {}, status: 'retrying', attempts: 2,
      response_status: 500, response_body: 'down', next_retry_at: now(), created_at: inSeconds(-hoursAgo * HOUR), delivered_at: null,
    });
    tables.webhook_deliveries.push(held('too-old', 25), held('held-up', 15));
    answers['/hook'] = refuse;
    expect(await retryFailedDeliveries()).toMatchObject({ processed: 1, failed: 1, expired: 1 });
    expect(received).toHaveLength(1);
    expect(to).toMatchObject({ status: 'disabled', failure_count: 10 });
  });

  it.each<[string, (to: Row) => void]>([
    ['an event that arrived, by a database clock that is ahead', (to) => {
      tables.webhook_deliveries.push({ delivery_id: 'arrived', endpoint_id: 'ep-1', status: 'delivered', attempts: 1, next_retry_at: null, created_at: inSeconds(2) });
      to.last_success_at = now();
    }],
    ['what another endpoint has missed', () => {
      endpoint('ep-other', '/other');
      tables.webhook_deliveries.push({ delivery_id: 'of-another', endpoint_id: 'ep-other', status: 'failed', attempts: 6, next_retry_at: null, created_at: now() });
    }],
  ])('does not count %s', async (_case, earlier) => {
    const to = endpoint();
    earlier(to);
    await elapse(12 * HOUR);
    answers['/hook'] = refuse;
    await deliverWebhook('ep-1', EVENT, { n: 1 });
    await deliverWebhook('ep-1', EVENT, { n: 2 });
    await passes(DAY);
    expect(tables.webhook_deliveries.filter((row) => row.attempts === 6 && row.endpoint_id === 'ep-1')).toHaveLength(2);
    expect(to).toMatchObject({ status: 'active', failure_count: 12 });
  });

  it('does not disable an endpoint before ten failures in a row', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    await deliverWebhook('ep-1', EVENT, { n: 1 });
    await passes(DAY);
    to.failure_count = 0; // the customer has activated it again
    await elapse(DAY);
    await deliverWebhook('ep-1', EVENT, { n: 2 });
    await passes(DAY);
    expect(to).toMatchObject({ status: 'active', failure_count: 6 });
  });

  it('does not count what failed before the last success', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    await deliverWebhook('ep-1', EVENT, { n: 1 });
    await passes(DAY);
    answers['/hook'] = accept;
    await deliverWebhook('ep-1', EVENT, { n: 2 });
    expect(to).toMatchObject({ failure_count: 0, last_success_at: now() });

    answers['/hook'] = refuse;
    await elapse(DAY);
    for (let i = 0; i < 2; i++) await deliverWebhook('ep-1', EVENT, { i });
    await passes(DAY);
    expect(to).toMatchObject({ status: 'active', failure_count: 12 });
  });

  it('does not disable an endpoint that accepts another event during the last attempt', async () => {
    const to = endpoint();
    answers['/hook'] = refuse;
    await deliverWebhook('ep-1', EVENT, { n: 1 });
    await deliverWebhook('ep-1', EVENT, { n: 2 });
    await passes(DAY);
    await deliverWebhook('ep-1', EVENT, { n: 3 });
    await passes(160 * MINUTE);
    await elapse(12 * HOUR);
    received = [];

    answers['/hook'] = silence;
    const lastAttempt = startRun();
    await until(() => received.length === 1);
    answers['/hook'] = accept;
    await deliverWebhook('ep-1', EVENT, { n: 4 });
    await elapse(15);
    expect(await lastAttempt.result).toMatchObject({ processed: 1, failed: 1 });
    expect(to).toMatchObject({ status: 'active', failure_count: 0 });
  });

  it('serves every endpoint, also when one has more due deliveries than it reads at a time', async () => {
    const [down, other] = [endpoint('ep-down', '/down'), endpoint('ep-other', '/other')];
    answers['/down'] = silence;
    const waits = (to: Row, i: number): Row => ({
      delivery_id: `${to.endpoint_id}-${i}`, endpoint_id: to.endpoint_id, event_type: EVENT, payload: {}, status: 'retrying',
      attempts: 1, response_status: null, response_body: null, next_retry_at: inSeconds(i), created_at: now(), delivered_at: null,
    });
    tables.webhook_deliveries.push(...Array.from({ length: 450 }, (_, i) => waits(down, i)), waits(other, 500));
    vi.setSystemTime(Date.now() + 10 * MINUTE * 1000);

    const run = startRun();
    await until(() => received.length === 2);
    expect(received.map((request) => request.path).sort()).toEqual(['/down', '/other']);
    for (const sent of [3, 4]) {
      await elapse(15);
      await until(() => received.length === sent);
    }
    await elapse(15);
    expect(await run.result).toMatchObject({ processed: 4, succeeded: 1, failed: 3 });
  });

  it('looks for no more endpoints once it has a hundred', async () => {
    for (let i = 0; i <= 100; i++) {
      endpoint(`ep-${i}`, `/e${i}`);
      answers[`/e${i}`] = silence;
      // Each endpoint has as many due deliveries as one query returns.
      for (let n = 0; n < 200; n++) {
        tables.webhook_deliveries.push({
          delivery_id: `d-${i}-${n}`, endpoint_id: `ep-${i}`, event_type: EVENT, payload: {}, status: 'retrying', attempts: 1,
          response_status: null, response_body: null, next_retry_at: inSeconds(i - 1000), created_at: now(), delivered_at: null,
        });
      }
    }
    const run = startRun();
    await until(() => received.length === 100);
    for (let i = 0; i < 50; i++) await new Promise((resolve) => { setImmediate(resolve); });
    expect(received.map((request) => request.path)).not.toContain('/e100');
    expect(received).toHaveLength(100);
    for (const sent of [200, 300]) {
      await elapse(15);
      await until(() => received.length === sent);
    }
    await elapse(15);
    expect(await run.result).toMatchObject({ processed: 300, failed: 300 });
  });

  it('gives up what is older than a day without sending it', async () => {
    const to = endpoint();
    const [old] = await dueDelivery(to);
    // Written before attempts were claimed: a first attempt that never ended.
    const lost = { ...old, delivery_id: 'lost', status: 'pending', attempts: 0, next_retry_at: null };
    tables.webhook_deliveries.push(lost);
    await elapse(DAY);
    const [recent] = await dueDelivery(to);

    expect(await retryFailedDeliveries()).toEqual({ processed: 1, succeeded: 1, failed: 0, expired: 2 });
    expect(received.map((request) => request.headers['x-ep-delivery'])).toEqual([recent.delivery_id]);
    expect([old, lost]).toEqual([
      expect.objectContaining({ status: 'failed', next_retry_at: null }),
      expect.objectContaining({ status: 'failed', next_retry_at: null }),
    ]);
  });

  it('starts no attempt that would not fit into the run, and leaves the rest for the next one', async () => {
    const rows = await dueDelivery(endpoint(), 5);
    answers['/hook'] = after(14, accept);
    const start = Date.now();
    const run = startRun();
    for (const sent of [1, 2, 3]) {
      await until(() => received.length === sent);
      await elapse(14);
    }
    expect(await run.result).toMatchObject({ processed: 3, succeeded: 3 });
    expect(Date.now() - start).toBeLessThan(60_000);
    expect(rows.map((row) => [row.status, row.attempts]))
      .toEqual([['delivered', 2], ['delivered', 2], ['delivered', 2], ['retrying', 1], ['retrying', 1]]);

    answers['/hook'] = accept;
    expect(await retryFailedDeliveries()).toMatchObject({ processed: 2, succeeded: 2 });
  });

  it.each<[string, typeof refuses]>([
    ['giving up old deliveries', (table, change) => table === 'webhook_deliveries' && change?.status === 'failed'],
    ['looking for due deliveries', (table, change) => table === 'webhook_deliveries' && !change],
    ['looking up the endpoint', (table, change) => table === 'webhook_endpoints' && !change],
    ['claiming the delivery', (table, change) => table === 'webhook_deliveries' && change?.attempts === 2],
  ])('fails, sends nothing and leaves the delivery due when the database fails while %s', async (_case, refusal) => {
    const [row] = await dueDelivery(endpoint());
    refuses = refusal;
    await expect(retryFailedDeliveries()).rejects.toThrow('connection refused');
    expect(received).toHaveLength(0);
    expect(row).toMatchObject({ status: 'retrying', attempts: 1, next_retry_at: now() });

    refuses = () => false;
    expect(await retryFailedDeliveries()).toMatchObject({ processed: 1, succeeded: 1 });
  });

  it('finishes the other endpoints before it reports a database error', async () => {
    const [stuck] = await dueDelivery(endpoint('ep-stuck', '/stuck'));
    const [other] = await dueDelivery(endpoint('ep-other', '/other'));
    answers['/other'] = after(10, accept);
    refuses = (table, _change, rows) => table === 'webhook_endpoints' && rows[0]?.endpoint_id === 'ep-stuck';
    const run = startRun();
    run.result.catch(() => {});
    await until(() => received.length === 1);
    await elapse(10);
    await expect(run.result).rejects.toThrow('connection refused');
    expect([stuck.status, other.status]).toEqual(['retrying', 'delivered']);
  });

  it('keeps a delivery that arrived when an earlier attempt fails later', async () => {
    const [row] = await dueDelivery(endpoint());
    answers['/hook'] = silence;
    const stalled = startRun();
    await until(() => received.length === 1);

    // The process of the first run stands still for longer than its claim holds.
    answers['/hook'] = accept;
    vi.setSystemTime(Date.now() + 5 * MINUTE * 1000);
    await retryFailedDeliveries();
    expect(row).toMatchObject({ status: 'delivered', attempts: 3 });

    await elapse(15);
    await stalled.result;
    expect(row).toMatchObject({ status: 'delivered', attempts: 3, next_retry_at: null });
  });
});

// ── The route ────────────────────────────────────────────────────────────────

describe('GET /api/cron/webhook-retry', () => {
  const call = (secret?: string) => runJob(new Request('https://ep.example/api/cron/webhook-retry', {
    headers: secret ? { authorization: `Bearer ${secret}` } : {},
  }) as any);

  beforeEach(() => { vi.stubEnv('CRON_SECRET', 'test-cron-secret-0123456789'); });

  it('runs for the cron secret only', async () => {
    await dueDelivery(endpoint());
    expect((await call()).status).toBe(401);
    expect((await call('test-cron-secret-9876543210')).status).toBe(401);
    expect(received).toHaveLength(0);

    const response = await call('test-cron-secret-0123456789');
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, processed: 1, succeeded: 1, failed: 0, expired: 0 });
    expect(received).toHaveLength(1);
  });

  it('answers 500 when the database does not, so the scheduler sees it', async () => {
    const [row] = await dueDelivery(endpoint());
    refuses = () => true;
    expect((await call('test-cron-secret-0123456789')).status).toBe(500);
    expect(received).toHaveLength(0);
    expect(row).toMatchObject({ status: 'retrying', attempts: 1 });
  });
});
