/**
 * EP Webhooks — Core Library
 *
 * Manages webhook endpoint registration, signed payload delivery,
 * retry logic with exponential backoff, and automatic disabling of an
 * endpoint that stays down.
 *
 * Signature scheme:
 *   Header: X-EP-Signature = HMAC-SHA256(secret, timestamp + '.' + body)
 *   Header: X-EP-Timestamp = Unix seconds
 *
 * @license Apache-2.0
 */

import crypto from 'crypto';
import type { IncomingMessage } from 'node:http';
import https from 'node:https';
import { lookup } from 'node:dns/promises';
import { getServiceClient } from '@/lib/supabase';
import { logger } from '../logger.js';
import { isNonPublicIpLiteral, isPublicAddress, pinnedLookup } from '../net/public-address.js';

// ── SSRF Protection ─────────────────────────────────────────────────────────

/**
 * Check whether a hostname is a well-known internal name or a non-public IP
 * literal. Used to prevent SSRF via webhook URLs. IP classification is an
 * allowlist (lib/net/public-address.ts): a deny-list of private ranges missed
 * the IPv6 families that carry an IPv4 target (NAT64, 6to4, IPv4-compatible)
 * and the unspecified address `::`, which connects to the local host.
 *
 * @param {string} hostname
 * @returns {boolean}
 */
function isPrivateHost(hostname: string): boolean {
  if (['localhost', '0.0.0.0'].includes(hostname)) return true;
  if (hostname.endsWith('.internal') || hostname.endsWith('.local')) return true;
  return isNonPublicIpLiteral(hostname);
}

/** Check a resolved address; anything that is not public unicast is refused. */
function isPrivateIp(ip: string): boolean {
  return !isPublicAddress(ip);
}

/**
 * Validate that a webhook URL does not target private/internal addresses.
 * Throws if the URL is invalid or targets a private host. On success returns the
 * validated public addresses so the caller can PIN the connection to one of
 * them (closing the DNS-rebinding TOCTOU — see deliverToPinnedAddress).
 *
 * @param {string} urlString
 * @returns {Promise<{ parsed: URL, addresses: {address:string, family:number}[] }>}
 * @throws {Error} If the URL targets a private/internal address
 */
export async function validateWebhookUrl(urlString: string): Promise<{ parsed: URL, addresses: any[] }> {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error('Invalid webhook URL');
  }

  // Literal-host guard (catches localhost / *.internal / IP-literal hostnames).
  if (isPrivateHost(parsed.hostname)) {
    throw new Error('Webhook URL must not target private or internal addresses');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Webhook URL must use https protocol');
  }

  // DNS guard: resolve the hostname and reject if ANY A/AAAA record is private.
  // Closes the SSRF hole where a public name (or a DNS-rebinding name) resolves
  // to a private/link-local address such as the cloud metadata endpoint. Run at
  // registration AND delivery time so a record flipped after registration is
  // caught before the request leaves.
  let addrs;
  try {
    addrs = await lookup(parsed.hostname, { all: true });
  } catch {
    throw new Error('Webhook URL host could not be resolved');
  }
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error('Webhook URL must not resolve to a private or internal address');
  }
  return { parsed, addresses: addrs };
}

// ── Constants ────────────────────────────────────────────────────────────────

/** Retry intervals in milliseconds (exponential backoff). */
const RETRY_INTERVALS_MS = [
  1 * 60 * 1000,       // 1 minute
  5 * 60 * 1000,       // 5 minutes
  30 * 60 * 1000,      // 30 minutes
  2 * 60 * 60 * 1000,  // 2 hours
  12 * 60 * 60 * 1000, // 12 hours
];

/** The first attempt and one more after each interval. */
const MAX_ATTEMPTS = RETRY_INTERVALS_MS.length + 1;

/** From the first attempt to the last one, at least (ms). */
const RETRY_PERIOD_MS = RETRY_INTERVALS_MS.reduce((sum, wait) => sum + wait, 0);

/** Failed attempts in a row before an endpoint can be switched off. */
const MAX_CONSECUTIVE_FAILURES = 10;

/** For how long an event must have failed to arrive before that (ms). */
const DISABLE_AFTER_MS = 24 * 60 * 60 * 1000;

/** Limit for one webhook delivery request, from connecting to the answer (ms). */
const DELIVERY_TIMEOUT_MS = 15_000;

/**
 * Whoever sends a delivery first moves its next_retry_at this far ahead (ms).
 * Until then no other run takes it, and if the sender dies it is due again.
 * Must stay longer than one attempt can take.
 */
const CLAIM_MS = 5 * 60 * 1000;

/** A delivery that has not arrived at this age is given up (ms). */
const MAX_DELIVERY_AGE_MS = 24 * 60 * 60 * 1000;

/** Due deliveries that the retry job reads at a time. */
const RETRY_BATCH_SIZE = 200;

/**
 * Once a run has this many endpoints to send to, it looks for no more. This
 * keeps the list that the next query leaves out short enough for a URL. With
 * more endpoints than this in arrears, those that are due longest come first.
 */
const RETRY_ENDPOINTS = 100;

/**
 * A run starts no attempt after this time (ms). The last one then still fits
 * into the 60 seconds that the route may take.
 */
const RETRY_RUN_MS = 40_000;

// ── Endpoint Management ──────────────────────────────────────────────────────

/**
 * Register a new webhook endpoint for a tenant.
 *
 * @param {string} tenantId - The tenant UUID
 * @param {string} url - The webhook URL to receive payloads
 * @param {string[]} events - Event types to subscribe to
 * @returns {Promise<{ endpoint: object, secret: string } | { error: string, status: number }>}
 */
export async function registerEndpoint(tenantId: string, url: string, events: string[]): Promise<any> {
  // SSRF protection: block private/internal URLs at registration time
  try {
    await validateWebhookUrl(url);
  } catch (err) {
    return { error: err.message, status: 422 };
  }

  const supabase = getServiceClient();
  const secret = `whsec_${crypto.randomBytes(32).toString('hex')}`;

  const { data: endpoint, error } = await supabase
    .from('webhook_endpoints')
    .insert({
      tenant_id: tenantId,
      url,
      secret,
      events,
    })
    .select()
    .single();

  if (error) {
    logger.error('[webhooks] registerEndpoint error:', error);
    return { error: 'Failed to register webhook endpoint', status: 500 };
  }

  return { endpoint, secret };
}

/**
 * Disable a webhook endpoint (e.g. after too many failures).
 *
 * @param {string} endpointId - The endpoint UUID
 * @returns {Promise<{ success: boolean } | { error: string, status: number }>}
 */
export async function disableEndpoint(endpointId: string): Promise<any> {
  const supabase = getServiceClient();

  const { error } = await supabase
    .from('webhook_endpoints')
    .update({ status: 'disabled', updated_at: new Date().toISOString() })
    .eq('endpoint_id', endpointId);

  if (error) {
    logger.error('[webhooks] disableEndpoint error:', error);
    return { error: 'Failed to disable endpoint', status: 500 };
  }

  return { success: true };
}

// ── Signing ──────────────────────────────────────────────────────────────────

/**
 * Compute the HMAC-SHA256 signature for a webhook payload.
 *
 * @param {string} secret - The endpoint's HMAC secret
 * @param {number} timestamp - Unix timestamp (seconds)
 * @param {object} payload - The event payload
 * @returns {string} Hex-encoded signature
 */
export function computeSignature(secret: string, timestamp: number, payload: any): string {
  const message = `${timestamp}.${JSON.stringify(payload)}`;
  return crypto.createHmac('sha256', secret).update(message).digest('hex');
}

// ── Pinned delivery (DNS-rebinding TOCTOU defense) ────────────────────────────

/**
 * POST a webhook body to a hostname while PINNING the TCP connection to a
 * specific, pre-validated IP address.
 *
 * The SSRF check in validateWebhookUrl resolves the hostname and rejects private
 * addresses. If the actual HTTP client then re-resolves independently (as
 * global fetch/undici does), an attacker controlling DNS can return a public IP
 * for the validation lookup and a private one (e.g. 169.254.169.254) for the
 * connection — a classic time-of-check/time-of-use rebinding. We eliminate the
 * second, independent resolution by handing node:https a `lookup` that ALWAYS
 * returns the address we already validated. TLS SNI and certificate validation
 * still use the real hostname (kept in the URL / servername), so pinning does
 * not weaken transport security.
 *
 * @param {URL} url the validated https URL
 * @param {string} pinnedAddress the validated public IP to connect to
 * @param {{ headers: object, body: string, timeoutMs: number }} opts
 * @returns {Promise<{ status:number, ok:boolean, body:string }>}
 */
function deliverToPinnedAddress(url: URL, pinnedAddress: string, { headers, body, timeoutMs }: any): Promise<any> {
  return new Promise((resolve, reject) => {
    let response: IncomingMessage | undefined;
    const req = https.request(
      {
        protocol: url.protocol,
        hostname: url.hostname, // preserved for SNI + cert validation
        servername: url.hostname,
        port: url.port || 443,
        path: `${url.pathname}${url.search}`,
        method: 'POST',
        headers: { ...headers, Host: url.host },
        // Pin the connection: force resolution to the already-validated IP so no
        // second, independent DNS lookup can rebind to an internal address.
        lookup: pinnedLookup(pinnedAddress),
      },
      (res) => {
        response = res;
        // Node sets statusCode before this callback fires and it never changes
        // afterward; read it once so a single already-guaranteed number backs
        // both the reported status and the 2xx check below.
        const statusCode = res.statusCode || 0;
        const chunks: any[] = [];
        let total = 0;
        const MAX = 8 * 1024; // we only keep a 4KB slice; cap the read defensively
        res.on('data', (c) => {
          total += c.length;
          if (total <= MAX) chunks.push(c);
          else res.destroy();
        });
        const settle = () => {
          clearTimeout(deadline);
          resolve({
            status: statusCode,
            ok: statusCode >= 200 && statusCode < 300,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        };
        res.on('end', settle);
        // Without 'end' the body was cut off, here or by the receiver. The
        // status has arrived all the same and decides.
        res.on('close', settle);
      },
    );
    // Limits the whole request. The socket's own timeout only limits silence, so
    // a receiver that sends a byte now and then could hold a run for hours.
    const deadline = setTimeout(() => {
      if (response) response.destroy();
      else req.destroy(new Error('Webhook delivery timed out'));
    }, timeoutMs);
    // Never follow redirects: node:https does not auto-follow, so a 3xx simply
    // surfaces as a non-2xx status which attemptDelivery treats as a failure.
    req.on('error', (err) => {
      clearTimeout(deadline);
      reject(err);
    });
    req.write(body);
    req.end();
  });
}

// ── Delivery ─────────────────────────────────────────────────────────────────

/**
 * Deliver a webhook event to an endpoint.
 *
 * Signs the payload with HMAC-SHA256 and POSTs it to the endpoint URL.
 * Records the delivery attempt in webhook_deliveries.
 *
 * @param {string} endpointId - The endpoint UUID
 * @param {string} eventType - The event type (e.g. 'receipt.created')
 * @param {object} payload - The event payload
 * @returns {Promise<{ delivery: object } | { error: string, status: number }>}
 */
export async function deliverWebhook(endpointId: string, eventType: string, payload: any): Promise<any> {
  const supabase = getServiceClient();

  // Fetch the endpoint
  const { data: endpoint, error: epErr } = await supabase
    .from('webhook_endpoints')
    .select('*')
    .eq('endpoint_id', endpointId)
    .maybeSingle();

  if (epErr) {
    logger.error('[webhooks] deliverWebhook endpoint lookup error:', epErr);
    return { error: 'Webhook endpoint could not be loaded', status: 503 };
  }
  if (!endpoint) {
    return { error: 'Webhook endpoint not found', status: 404 };
  }

  if (endpoint.status !== 'active') {
    return { error: 'Webhook endpoint is not active', status: 422 };
  }

  // Create the delivery record
  const { data: delivery, error: delErr } = await supabase
    .from('webhook_deliveries')
    .insert({
      endpoint_id: endpointId,
      event_type: eventType,
      payload,
      attempts: 1,
      next_retry_at: new Date(Date.now() + CLAIM_MS).toISOString(),
    })
    .select()
    .single();

  if (delErr) {
    logger.error('[webhooks] deliverWebhook insert error:', delErr);
    return { error: 'Failed to create delivery record', status: 500 };
  }

  // Attempt the delivery
  const result = await attemptDelivery(supabase, endpoint, delivery);
  return result;
}

function endpointAcceptsEvent(events: unknown, eventType: string): boolean {
  if (!Array.isArray(events)) return false;
  return events.some((candidate) => {
    if (candidate === '*' || candidate === eventType) return true;
    return typeof candidate === 'string'
      && candidate.endsWith('.*')
      && eventType.startsWith(candidate.slice(0, -1));
  });
}

/**
 * Persist and attempt one tenant event against every subscribed active endpoint.
 * A successful return means there is durable per-endpoint delivery state; it
 * never treats endpoint registration or an in-memory acknowledgement as delivery.
 */
export async function deliverTenantEvent(
  tenantId: string,
  eventType: string,
  payload: any,
): Promise<any> {
  const supabase = getServiceClient();
  const { data: endpoints, error } = await supabase
    .from('webhook_endpoints')
    .select('endpoint_id, events')
    .eq('tenant_id', tenantId)
    .eq('status', 'active');

  if (error) {
    logger.error('[webhooks] tenant endpoint lookup failed:', error);
    return { error: 'Failed to load webhook endpoints', status: 500 };
  }

  const subscribed = (endpoints || []).filter((endpoint) =>
    endpointAcceptsEvent(endpoint.events, eventType));
  if (subscribed.length === 0) {
    return { error: 'No active webhook endpoint subscribes to this event', status: 409 };
  }

  const attempts = await Promise.all(subscribed.map(async (endpoint) => {
    const result = await deliverWebhook(endpoint.endpoint_id, eventType, payload);
    return {
      endpoint_id: endpoint.endpoint_id,
      delivery_id: result.delivery?.delivery_id || null,
      status: result.delivery?.status || 'failed',
      error: result.error || null,
    };
  }));

  const deliveryState = attempts.every((attempt) => attempt.status === 'delivered')
    ? 'delivered'
    : attempts.some((attempt) => ['pending', 'retrying'].includes(attempt.status))
      ? 'retrying'
      : 'failed';
  return { delivery_state: deliveryState, deliveries: attempts };
}

/**
 * Attempt to POST the signed payload to the endpoint URL. The caller has already
 * counted this attempt and claimed the delivery (see CLAIM_MS).
 *
 * @param {object} supabase - Supabase client
 * @param {object} endpoint - The webhook endpoint record
 * @param {object} delivery - The webhook delivery record
 * @returns {Promise<{ delivery: object } | { error: string, status: number }>}
 */
async function attemptDelivery(supabase: any, endpoint: any, delivery: any): Promise<any> {
  // DNS rebinding protection: re-validate AND resolve the URL at delivery time,
  // then PIN the connection to the address we just validated so the actual
  // request cannot re-resolve to a rebind (169.254.169.254 / internal). Closes
  // the TOCTOU between the SSRF check and the outbound connection.
  let validated;
  try {
    validated = await validateWebhookUrl(endpoint.url);
  } catch (err) {
    return await handleFailure(supabase, endpoint, delivery, null, `SSRF blocked: ${err.message}`);
  }

  const timestamp = Math.floor(Date.now() / 1000);
  const signature = computeSignature(endpoint.secret, timestamp, delivery.payload);

  try {
    const pinned = validated.addresses[0];
    const response = await deliverToPinnedAddress(
      validated.parsed,
      pinned.address,
      {
        headers: {
          'Content-Type': 'application/json',
          'X-EP-Signature': signature,
          'X-EP-Timestamp': String(timestamp),
          'X-EP-Event': delivery.event_type,
          'X-EP-Delivery': delivery.delivery_id,
        },
        body: JSON.stringify(delivery.payload),
        timeoutMs: DELIVERY_TIMEOUT_MS,
      },
    );

    if (response.status >= 300 && response.status < 400) {
      return await handleFailure(supabase, endpoint, delivery, response.status, 'Webhook endpoint returned a redirect; redirects are not followed');
    }

    const responseBody = response.body || '';

    if (response.ok) {
      // Success — update delivery and endpoint
      const { data: updated, error } = await supabase
        .from('webhook_deliveries')
        .update({
          status: 'delivered',
          next_retry_at: null,
          response_status: response.status,
          response_body: responseBody.slice(0, 4096),
          delivered_at: new Date().toISOString(),
        })
        .eq('delivery_id', delivery.delivery_id)
        .select()
        .single();
      if (error) logger.error('[webhooks] delivered, but not recorded:', error);

      await supabase
        .from('webhook_endpoints')
        .update({
          failure_count: 0,
          last_success_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        })
        .eq('endpoint_id', endpoint.endpoint_id);

      return { delivery: updated };
    }

    // Non-2xx — mark as failed / schedule retry
    return await handleFailure(
      supabase,
      endpoint,
      delivery,
      response.status,
      responseBody.slice(0, 4096),
    );
  } catch (err) {
    // Network error or timeout
    return await handleFailure(
      supabase,
      endpoint,
      delivery,
      null,
      err.message,
    );
  }
}

/**
 * Whether an endpoint stays down, so that sending to it should end.
 *
 * The day counts from the first event that has not arrived since the last
 * success, not from that success: an endpoint that seldom gets an event is not
 * dead because the last one was long ago. And only a delivery that is out of
 * retries decides, so that one failure long after an outage does not cut the
 * retries of that delivery short.
 */
async function staysDown(supabase: any, endpoint: any, delivery: any, failures: number): Promise<boolean> {
  // The last attempt, or the time for all of them when a backlog delays them.
  const outOfRetries = delivery.attempts >= MAX_ATTEMPTS
    || Date.now() - Date.parse(delivery.created_at) >= RETRY_PERIOD_MS;
  if (failures < MAX_CONSECUTIVE_FAILURES || !outOfRetries) return false;

  const { data: missed, error } = await supabase
    .from('webhook_deliveries')
    .select('delivery_id')
    .eq('endpoint_id', endpoint.endpoint_id)
    .neq('status', 'delivered')
    .gt('created_at', endpoint.last_success_at || endpoint.created_at)
    .lt('created_at', new Date(Date.now() - DISABLE_AFTER_MS).toISOString())
    .limit(1);
  if (error) logger.error('[webhooks] could not check for how long the endpoint has failed:', error);
  return missed?.length > 0;
}

/**
 * Handle a failed delivery attempt — schedule retry or mark as failed.
 */
async function handleFailure(supabase: any, endpoint: any, delivery: any, responseStatus: any, responseBody: string): Promise<any> {
  const canRetry = delivery.attempts < MAX_ATTEMPTS;

  const { data: updated, error } = await supabase
    .from('webhook_deliveries')
    .update({
      response_status: responseStatus,
      response_body: responseBody,
      status: canRetry ? 'retrying' : 'failed',
      next_retry_at: canRetry
        ? new Date(Date.now() + RETRY_INTERVALS_MS[delivery.attempts - 1]).toISOString()
        : null,
    })
    .eq('delivery_id', delivery.delivery_id)
    // Only while the claim is still ours: a later run may have delivered it.
    .eq('next_retry_at', delivery.next_retry_at)
    .select()
    .maybeSingle();
  if (error) logger.error('[webhooks] failed attempt not recorded:', error);

  // Update endpoint failure tracking
  const newFailureCount = endpoint.failure_count + 1;
  const endpointUpdate: any = {
    failure_count: newFailureCount,
    last_failure_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

  const disable = await staysDown(supabase, endpoint, delivery, newFailureCount);
  if (disable) {
    endpointUpdate.status = 'disabled';
    logger.warn(
      `[webhooks] Auto-disabling endpoint ${endpoint.endpoint_id} after ${newFailureCount} consecutive failures`,
    );
  }

  let update = supabase
    .from('webhook_endpoints')
    .update(endpointUpdate)
    .eq('endpoint_id', endpoint.endpoint_id);
  // Not when it has accepted another event during this attempt.
  if (disable) update = update.eq('failure_count', endpoint.failure_count);
  await update;

  return { delivery: updated };
}

// ── Retry Worker ─────────────────────────────────────────────────────────────

/**
 * Send one due delivery again, or give it up.
 *
 * @param {object} supabase - Supabase client
 * @param {object} due - delivery_id, endpoint_id, attempts and next_retry_at
 * @returns {Promise<'delivered' | 'failed' | null>} null when another run has it
 */
async function retryDelivery(supabase: any, due: any): Promise<'delivered' | 'failed' | null> {
  const { data: endpoint, error: endpointError } = await supabase
    .from('webhook_endpoints')
    .select('*')
    .eq('endpoint_id', due.endpoint_id)
    .maybeSingle();
  if (endpointError) throw new Error(`webhook endpoint lookup failed: ${endpointError.message}`);

  // Out of attempts because a sender died, or switched off or deleted since.
  const giveUp = due.attempts >= MAX_ATTEMPTS || endpoint?.status !== 'active';

  // Of several runs only one still finds the old next_retry_at. That one sends.
  const { data: claimed, error: claimError } = await supabase
    .from('webhook_deliveries')
    .update(giveUp
      ? { status: 'failed', next_retry_at: null }
      : { status: 'retrying', attempts: due.attempts + 1, next_retry_at: new Date(Date.now() + CLAIM_MS).toISOString() })
    .eq('delivery_id', due.delivery_id)
    .eq('next_retry_at', due.next_retry_at)
    .select()
    .maybeSingle();
  if (claimError) throw new Error(`webhook delivery claim failed: ${claimError.message}`);
  if (!claimed) return null;
  if (giveUp) return 'failed';

  const result = await attemptDelivery(supabase, endpoint, claimed);
  return result.delivery?.status === 'delivered' ? 'delivered' : 'failed';
}

/**
 * Send every delivery that is due again. Called by /api/cron/webhook-retry.
 *
 * Runs may overlap or die: each attempt is sent at most once, and an attempt
 * that got lost is made up for by the next one. A database error ends the run
 * with an exception; what it did not reach stays due.
 *
 * @returns {Promise<{ processed: number, succeeded: number, failed: number, expired: number }>}
 *   `failed` counts failed attempts, also those that will be repeated.
 */
export async function retryFailedDeliveries(): Promise<{ processed: number, succeeded: number, failed: number, expired: number }> {
  const supabase = getServiceClient();
  const startedAt = Date.now();

  // After an outage of this job, or before its first run, there can be events
  // that are too old to be of use to anyone.
  const { count: expired, error: expireError } = await supabase
    .from('webhook_deliveries')
    .update({ status: 'failed', next_retry_at: null }, { count: 'exact' })
    .in('status', ['pending', 'retrying'])
    .lt('created_at', new Date(startedAt - MAX_DELIVERY_AGE_MS).toISOString());
  if (expireError) throw new Error(`webhook delivery expiry failed: ${expireError.message}`);

  // An endpoint that is down can have more due deliveries than one query
  // returns. The next query leaves it out, so that the others get their turn.
  const queues = new Map<string, any[]>();
  let batch: any[];
  do {
    // 'pending' is a first attempt whose sender died, once it is due.
    let query = supabase
      .from('webhook_deliveries')
      .select('delivery_id, endpoint_id, attempts, next_retry_at')
      .in('status', ['pending', 'retrying'])
      .lte('next_retry_at', new Date(startedAt).toISOString());
    if (queues.size) query = query.not('endpoint_id', 'in', `(${[...queues.keys()].join(',')})`);
    const { data, error } = await query
      .order('next_retry_at', { ascending: true })
      .limit(RETRY_BATCH_SIZE);
    if (error) throw new Error(`webhook delivery query failed: ${error.message}`);
    batch = data || [];
    for (const delivery of batch) {
      queues.set(delivery.endpoint_id, [...(queues.get(delivery.endpoint_id) || []), delivery]);
    }
  } while (batch.length === RETRY_BATCH_SIZE && queues.size < RETRY_ENDPOINTS);

  const summary = { processed: 0, succeeded: 0, failed: 0, expired: expired || 0 };

  // Endpoints side by side, the deliveries of one endpoint in turn: a slow
  // receiver holds up its own deliveries only, and its failures are counted.
  const runs = await Promise.allSettled([...queues.values()].map(async (queue) => {
    for (const delivery of queue) {
      if (Date.now() - startedAt >= RETRY_RUN_MS) return;
      const outcome = await retryDelivery(supabase, delivery);
      if (!outcome) continue;
      summary.processed++;
      if (outcome === 'delivered') summary.succeeded++;
      else summary.failed++;
    }
  }));

  const broken = runs.find((run) => run.status === 'rejected');
  if (broken) throw broken.reason;
  return summary;
}
