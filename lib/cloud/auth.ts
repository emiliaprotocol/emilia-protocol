/**
 * Cloud Control Plane — Authentication Middleware
 *
 * Authenticates incoming requests against the tenant_api_keys table.
 * Extracts the API key from `Authorization: Bearer ep_...` (or `ept_...`),
 * hashes it, and looks up the active (non-revoked, non-expired) record.
 *
 * Uses getGuardedClient() so the lookup is read-only and cannot
 * accidentally mutate trust-bearing tables.
 *
 * @license Apache-2.0
 */

import crypto from 'crypto';
import { AuthUnavailableError } from '@/lib/errors';
import { getGuardedClient } from '@/lib/write-guard';
import { logger } from '../logger.js';

// A type alias (not an interface) so it carries an implicit index signature
// and stays directly assignable to authorize.ts's CloudAuthResultLike
// (which has an `[key: string]: unknown` member) without per-call-site casts.
export type CloudAuthContext = {
  tenantId: string;
  environment: string;
  permissions: string[];
  keyId: string;
};

/**
 * Authenticate a cloud control plane request.
 *
 * @param request - The incoming HTTP request
 * @returns the auth context, or null when the key is not valid
 * @throws {AuthUnavailableError} when nobody could look the key up
 */
export async function authenticateCloudRequest(request: Request): Promise<CloudAuthContext | null> {
  try {
    const authHeader = request.headers.get('authorization');
    if (!authHeader) return null;

    // Accept both ep_ and ept_ prefixed keys, and only those. The previous
    // pattern was /^Bearer\s+(e?pt?_\S+)$/i, in which only `p` was mandatory —
    // so `p_…` and `pt_…` matched too. The SHA-256 key lookup below is the real
    // gate and rejected them, but a prefix filter that admits prefixes the
    // issuer never mints is a filter that is not doing its job.
    const bearerMatch = authHeader.match(/^Bearer\s+((?:ep|ept)_\S+)$/i);
    if (!bearerMatch) return null;

    const rawKey = bearerMatch[1];
    const keyHash = crypto.createHash('sha256').update(rawKey).digest('hex');

    const supabase = getGuardedClient();

    const { data: keyRow, error } = await supabase
      .from('tenant_api_keys')
      .select('key_id, tenant_id, environment, permissions, expires_at, revoked_at')
      .eq('key_hash', keyHash)
      .is('revoked_at', null)
      .maybeSingle();

    if (error) throw new AuthUnavailableError(error);
    if (!keyRow) return null;

    // Check expiry
    if (keyRow.expires_at && new Date(keyRow.expires_at) <= new Date()) {
      return null;
    }

    // Verify the tenant is active
    const { data: tenant, error: tenantErr } = await supabase
      .from('tenants')
      .select('tenant_id, status')
      .eq('tenant_id', keyRow.tenant_id)
      .maybeSingle();

    if (tenantErr) throw new AuthUnavailableError(tenantErr);
    if (!tenant || tenant.status !== 'active') {
      return null;
    }

    // Normalize permissions — the column may be an array or null.
    // Default to empty (no permissions) for safety; explicit grants required.
    const permissions = Array.isArray(keyRow.permissions) ? keyRow.permissions : [];

    return {
      tenantId: keyRow.tenant_id,
      environment: keyRow.environment,
      permissions,
      keyId: keyRow.key_id,
    };
  } catch (err) {
    // Not `null`: that means the key is invalid, and a caller told so in an
    // outage replaces a key that works.
    logger.error('[cloud/auth] key could not be looked up:', err);
    throw err instanceof AuthUnavailableError ? err : new AuthUnavailableError(err);
  }
}
