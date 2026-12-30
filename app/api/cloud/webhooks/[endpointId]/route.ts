import { NextRequest, NextResponse } from 'next/server';
import { authenticateCloudRequest } from '@/lib/cloud/auth';
import { requirePermission } from '@/lib/cloud/authorize';
import { getGuardedClient } from '@/lib/write-guard';
import { validateWebhookUrl } from '@/lib/cloud/webhooks';
import { AuthUnavailableError, epDbError, EP_ERRORS, epProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { logger } from '../../../../../lib/logger.js';

const MAX_BODY_BYTES = 64 * 1024;

// Columns safe to return on any read/update response. Deliberately EXCLUDES
// `secret` (the plaintext whsec_... HMAC signing key): it is shown exactly once
// at creation (registerEndpoint / POST) and must never be re-served on GET/PUT.
const PUBLIC_ENDPOINT_COLUMNS =
  'endpoint_id, url, events, status, failure_count, last_success_at, last_failure_at, created_at, updated_at';

/**
 * GET /api/cloud/webhooks/[endpointId]
 *
 * Get details of a specific webhook endpoint.
 * Requires: read permission.
 */
export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ endpointId: string }> }
) {
  try {
    const auth = await authenticateCloudRequest(request);
    if (!auth) return EP_ERRORS.UNAUTHORIZED();
    requirePermission(auth, 'read');

    const { endpointId } = await params;
    const supabase = getGuardedClient();

    const { data: endpoint, error } = await supabase
      .from('webhook_endpoints')
      .select(PUBLIC_ENDPOINT_COLUMNS) // never fetch/serialize the plaintext HMAC secret on read
      .eq('endpoint_id', endpointId)
      .eq('tenant_id', auth.tenantId)
      .maybeSingle();

    if (error) {
      logger.error('[cloud/webhooks] GET error:', error);
      return epDbError(500, 'webhook_query_failed', error, 'cloud/webhooks/id');
    }

    if (!endpoint) {
      return EP_ERRORS.NOT_FOUND('Webhook endpoint');
    }

    return NextResponse.json({
      endpoint,
      tenant_id: auth.tenantId,
    });
  } catch (err) {
    if (err instanceof AuthUnavailableError) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (err.name === 'CloudAuthorizationError') {
      return epProblem(403, 'forbidden', err.message);
    }
    logger.error('[cloud/webhooks/[endpointId]] GET error:', err);
    return EP_ERRORS.INTERNAL();
  }
}

/**
 * PUT /api/cloud/webhooks/[endpointId]
 *
 * Update a webhook endpoint (URL, events, status).
 * Requires: write permission.
 *
 * Body: { url?: string, events?: string[], status?: 'active' | 'paused' | 'disabled' }
 */
export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ endpointId: string }> }
) {
  try {
    const auth = await authenticateCloudRequest(request);
    if (!auth) return EP_ERRORS.UNAUTHORIZED();
    requirePermission(auth, 'write');

    const { endpointId } = await params;
    const parsed = await readEpJson(request, MAX_BODY_BYTES);
    if (!parsed.ok) return parsed.response;
    const body = parsed.value;
    const supabase = getGuardedClient();

    // Verify ownership
    const { data: existing, error: lookupErr } = await supabase
      .from('webhook_endpoints')
      .select('endpoint_id')
      .eq('endpoint_id', endpointId)
      .eq('tenant_id', auth.tenantId)
      .maybeSingle();

    if (lookupErr) {
      logger.error('[cloud/webhooks] PUT lookup error:', lookupErr);
      return epDbError(500, 'webhook_query_failed', lookupErr, 'cloud/webhooks/id');
    }

    if (!existing) {
      return EP_ERRORS.NOT_FOUND('Webhook endpoint');
    }

    // Build update object
    const update: { updated_at: string, url?: any, events?: any, status?: any, failure_count?: number } =
      { updated_at: new Date().toISOString() };

    if (body.url !== undefined) {
      try {
        await validateWebhookUrl(body.url);
      } catch (err) {
        return epProblem(422, 'invalid_webhook_url', err.message || 'Webhook URL is not allowed');
      }
      update.url = body.url;
    }

    if (body.events !== undefined) {
      if (!Array.isArray(body.events) || body.events.length === 0) {
        return epProblem(400, 'invalid_events', 'At least one event type is required');
      }
      update.events = body.events;
    }

    if (body.status !== undefined) {
      if (!['active', 'paused', 'disabled'].includes(body.status)) {
        return epProblem(400, 'invalid_status', 'Status must be active, paused, or disabled');
      }
      update.status = body.status;
      // Reset failure count when re-enabling
      if (body.status === 'active') {
        update.failure_count = 0;
      }
    }

    const { data: updated, error: updateErr } = await supabase
      .from('webhook_endpoints')
      .update(update)
      .eq('endpoint_id', endpointId)
      .eq('tenant_id', auth.tenantId) // carry tenant scope into the mutation itself (defense-in-depth)
      .select(PUBLIC_ENDPOINT_COLUMNS) // never return the plaintext HMAC secret on update
      .single();

    if (updateErr) {
      logger.error('[cloud/webhooks] PUT update error:', updateErr);
      return epDbError(500, 'webhook_update_failed', updateErr, 'cloud/webhooks/id');
    }

    return NextResponse.json({
      endpoint: updated,
      tenant_id: auth.tenantId,
    });
  } catch (err) {
    if (err instanceof AuthUnavailableError) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (err.name === 'CloudAuthorizationError') {
      return epProblem(403, 'forbidden', err.message);
    }
    logger.error('[cloud/webhooks/[endpointId]] PUT error:', err);
    return EP_ERRORS.INTERNAL();
  }
}

/**
 * DELETE /api/cloud/webhooks/[endpointId]
 *
 * Remove a webhook endpoint and its delivery history.
 * Requires: write permission.
 */
export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ endpointId: string }> }
) {
  try {
    const auth = await authenticateCloudRequest(request);
    if (!auth) return EP_ERRORS.UNAUTHORIZED();
    requirePermission(auth, 'write');

    const { endpointId } = await params;
    const supabase = getGuardedClient();

    // Verify ownership
    const { data: existing, error: lookupErr } = await supabase
      .from('webhook_endpoints')
      .select('endpoint_id')
      .eq('endpoint_id', endpointId)
      .eq('tenant_id', auth.tenantId)
      .maybeSingle();

    if (lookupErr) {
      logger.error('[cloud/webhooks] DELETE lookup error:', lookupErr);
      return epDbError(500, 'webhook_query_failed', lookupErr, 'cloud/webhooks/id');
    }

    if (!existing) {
      return EP_ERRORS.NOT_FOUND('Webhook endpoint');
    }

    // Delete deliveries first (FK constraint)
    await supabase
      .from('webhook_deliveries')
      .delete()
      .eq('endpoint_id', endpointId);

    // Delete the endpoint
    const { error: deleteErr } = await supabase
      .from('webhook_endpoints')
      .delete()
      .eq('endpoint_id', endpointId)
      .eq('tenant_id', auth.tenantId); // carry tenant scope into the mutation itself (defense-in-depth)

    if (deleteErr) {
      logger.error('[cloud/webhooks] DELETE error:', deleteErr);
      return epDbError(500, 'webhook_delete_failed', deleteErr, 'cloud/webhooks/id');
    }

    return NextResponse.json({
      deleted: true,
      endpoint_id: endpointId,
      tenant_id: auth.tenantId,
    });
  } catch (err) {
    if (err instanceof AuthUnavailableError) return EP_ERRORS.AUTH_UNAVAILABLE();
    if (err.name === 'CloudAuthorizationError') {
      return epProblem(403, 'forbidden', err.message);
    }
    logger.error('[cloud/webhooks/[endpointId]] DELETE error:', err);
    return EP_ERRORS.INTERNAL();
  }
}
