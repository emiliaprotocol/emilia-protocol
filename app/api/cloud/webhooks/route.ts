import { NextRequest, NextResponse } from 'next/server';
import { authenticateCloudRequest } from '@/lib/cloud/auth';
import { requirePermission } from '@/lib/cloud/authorize';
import { getGuardedClient } from '@/lib/write-guard';
import { registerEndpoint } from '@/lib/cloud/webhooks';
import { AuthUnavailableError, epDbError, EP_ERRORS, epProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../lib/logger.js';

const MAX_BODY_BYTES = 64 * 1024;

/**
 * GET /api/cloud/webhooks
 *
 * List all webhook endpoints for the authenticated tenant.
 * Requires: read permission.
 */
export async function GET(request: NextRequest) {
  try {
    const auth = await authenticateCloudRequest(request);
    if (!auth) return EP_ERRORS.UNAUTHORIZED();
    requirePermission(auth, 'read');

    const supabase = getGuardedClient();

    const { data: endpoints, error } = await supabase
      .from('webhook_endpoints')
      .select('endpoint_id, url, events, status, failure_count, last_success_at, last_failure_at, created_at, updated_at')
      .eq('tenant_id', auth.tenantId)
      .order('created_at', { ascending: false });

    if (error) {
      logger.error('[cloud/webhooks] List error:', error);
      return epDbError(500, 'webhooks_query_failed', error, 'cloud/webhooks');
    }

    return NextResponse.json({
      endpoints: endpoints || [],
      count: (endpoints || []).length,
      tenant_id: auth.tenantId,
    });
  } catch (err) {
    if (err instanceof AuthUnavailableError) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (err.name === 'CloudAuthorizationError') {
      return epProblem(403, 'forbidden', err.message);
    }
    logger.error('[cloud/webhooks] Error:', err);
    return EP_ERRORS.INTERNAL();
  }
}

/**
 * POST /api/cloud/webhooks
 *
 * Create a new webhook endpoint.
 * Requires: write permission.
 *
 * Body: { url: string, events: string[] }
 * Returns the endpoint with the HMAC signing secret (shown only once).
 */
export async function POST(request: NextRequest) {
  try {
    const auth = await authenticateCloudRequest(request);
    if (!auth) return EP_ERRORS.UNAUTHORIZED();
    requirePermission(auth, 'write');

    const parsed = await readEpJson(request, MAX_BODY_BYTES);
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;
    const { url, events } = body;

    if (!url || typeof url !== 'string') {
      return epProblem(400, 'invalid_url', 'A valid webhook URL is required');
    }

    // Shape-only pre-check. The authoritative gate is validateWebhookUrl inside
    // registerEndpoint below: https-only, literal-host guard, and a DNS resolve
    // that rejects private/link-local answers. This check accepted http: and
    // told the caller so, only for that deeper layer to refuse it — a message
    // that named a protocol the platform has never delivered over.
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'https:') {
        return epProblem(400, 'invalid_url', 'Webhook URL must use HTTPS');
      }
    } catch {
      return epProblem(400, 'invalid_url', 'Webhook URL is not a valid URL');
    }

    if (!Array.isArray(events) || events.length === 0) {
      return epProblem(400, 'invalid_events', 'At least one event type is required');
    }

    const result = await registerEndpoint(auth.tenantId, url, events) as { endpoint?: any, secret?: string, error?: string, status?: number };

    if (result.error) {
      return epProblem(result.status || 500, 'webhook_creation_failed', result.error);
    }

    return NextResponse.json({
      endpoint: result.endpoint,
      secret: result.secret,
      tenant_id: auth.tenantId,
    }, { status: 201 });
  } catch (err) {
    if (err instanceof AuthUnavailableError) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (err.name === 'CloudAuthorizationError') {
      return epProblem(403, 'forbidden', err.message);
    }
    logger.error('[cloud/webhooks] POST error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
