// @license Apache-2.0
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import crypto from 'crypto';
import { getSupabaseConfig } from '@/lib/env';
import { sha256 } from '@/lib/crypto';
import { siemEvent } from './siem.js';
import { logger } from './logger.js';
import { authorizeProtocolRequest } from './auth/protocol-request-authorization.js';
import { ROW_ID_FORM } from './entity-id.js';
export {
  authEntityId,
  authEntityDbId,
  authEntityActor,
  authEntityOrganizationId,
  authEntityIsOperator,
  authEntityScore,
  authEntityReceiptSubmitter,
} from './auth-projections.js';

/**
 * Minimal shape of a fetch-style Request this module needs: only the
 * `authorization` header is read. Accepts the real Next.js `Request` as well
 * as the lightweight header-only shims some callers (cloud SSR pages, tests)
 * construct.
 */
export interface AuthenticatableRequest {
  headers: { get(name: string): string | null };
  method?: string;
  url?: string;
  nextUrl?: { pathname?: string };
}

/**
 * Result of authenticateRequest(). Modeled as one interface with every field
 * optional (rather than a strict discriminated union) because the ~100+ call
 * sites across app/api access `auth.error`, `auth.entity`, etc. without a
 * shared narrowing discriminant — a strict union would break property access
 * at every one of those sites. The success and failure fields are mutually
 * exclusive at runtime: `error`/`code`/`status` are only set on failure,
 * `entity`/`permissions`/`auth_strength` only on success.
 */
export interface AuthResult {
  /** Present only on failure. */
  error?: string;
  code?: string;
  status?: number;
  /** Present only on success. Raw `entities` row (or a bare id string for
   * legacy callers) from resolve_authenticated_actor — genuinely dynamic,
   * external (RPC) data. */
  entity?: Record<string, any> | string;
  permissions?: string[] | null;
  auth_strength?: string | null;
}

/**
 * supabase-js always asks for <url>/rest/v1/<path>. PostgREST itself serves
 * <url>/<path>.
 */
const postgrestDirectFetch: typeof fetch = (input, init) => {
  if (input instanceof Request) return fetch(input, init);
  const target = new URL(input);
  if (target.pathname.startsWith('/rest/v1/')) {
    target.pathname = target.pathname.slice('/rest/v1'.length);
  }
  return fetch(target, init);
};

export function getServiceClient(): SupabaseClient {
  const { url, serviceRoleKey, postgrestDirect } = getSupabaseConfig();
  if (!url || !serviceRoleKey) {
    throw new Error('Missing Supabase environment variables');
  }

  // Never retain a mutable service-role client across requests. Supabase
  // clients carry mutable auth/header state; a process-scoped singleton can
  // therefore bleed request context between warm serverless invocations.
  return createClient(url, serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
    ...(postgrestDirect ? { global: { fetch: postgrestDirectFetch } } : {}),
  });
}

export function generateApiKey(): { key: string; hash: string; prefix: string } {
  const key = `ep_live_${crypto.randomBytes(32).toString('hex')}`;
  const hash = sha256(key);
  return { key, hash, prefix: key.slice(0, 16) };
}

export function hashApiKey(key: string): string {
  return sha256(key);
}

export async function authenticateRequest(request: AuthenticatableRequest): Promise<AuthResult> {
  const authHeader = request.headers.get('authorization');
  if (!authHeader?.startsWith('Bearer ep_')) {
    return {
      error: 'Missing or invalid API key. Use: Authorization: Bearer ep_live_...',
      code: 'missing_key',
      status: 401,
    };
  }

  const apiKey = authHeader.replace('Bearer ', '');
  const keyHash = hashApiKey(apiKey);

  let supabase: SupabaseClient;
  try {
    supabase = getServiceClient();
  } catch (err) {
    logger.error('[auth] Failed to initialize Supabase client:', err);
    return {
      error: 'Authentication service unavailable',
      code: 'auth_service_unavailable',
      status: 503,
    };
  }

  // Single-roundtrip auth: api_keys lookup + last_used_at update + entity fetch
  // via resolve_authenticated_actor RPC (replaces 3 serial REST calls).
  const { data: authResult, error: rpcError } = await supabase.rpc('resolve_authenticated_actor', {
    p_key_hash: keyHash,
  });

  if (rpcError) {
    logger.error('[auth] RPC error:', rpcError);
    return {
      error: 'Authentication service unavailable',
      code: 'auth_service_unavailable',
      status: 503,
    };
  }

  if (!authResult || authResult.error) {
    const reason = authResult?.reason || 'unknown';
    const code = authResult?.error || 'auth_failed';
    logger.warn(`[auth] Auth failed: ${code} (${reason}), hash prefix ${keyHash.slice(0, 8)}`);

    // SIEM: unauthorized access attempts are high-severity security events
    siemEvent('UNAUTHORIZED_ACCESS_ATTEMPT', {
      code,
      reason,
      key_hash_prefix: keyHash.slice(0, 8),
    });

    if (code === 'malformed_key_record') {
      return { error: 'Internal error during authentication', code, status: 500 };
    }
    return { error: 'Authentication failed', code, status: 401 };
  }

  // An entity ID in the form of a row ID is read as that row by the lookups
  // that take either. New ones are refused; one from before that names the row
  // of another entity does not authenticate.
  const { id: rowId, entity_id: entityId } = authResult.entity ?? {};
  if (typeof entityId === 'string' && ROW_ID_FORM.test(entityId)) {
    const { data: named, error: namedError } = await supabase
      .from('entities')
      .select('id')
      .eq('id', entityId)
      .maybeSingle();
    if (namedError) {
      logger.error('[auth] Could not check the entity ID:', namedError);
      return {
        error: 'Authentication service unavailable',
        code: 'auth_service_unavailable',
        status: 503,
      };
    }
    if (named && named.id !== rowId) {
      logger.warn(`[auth] Auth failed: the entity ID names another entity, hash prefix ${keyHash.slice(0, 8)}`);
      siemEvent('UNAUTHORIZED_ACCESS_ATTEMPT', {
        code: 'auth_failed',
        reason: 'entity_id_names_another_entity',
        key_hash_prefix: keyHash.slice(0, 8),
      });
      return { error: 'Authentication failed', code: 'auth_failed', status: 401 };
    }
  }

  const authenticated: AuthResult = {
    entity: authResult.entity,
    permissions: authResult.permissions,
    auth_strength: authResult.auth_strength || null,
  };

  // Authentication alone never admits a protocol mutation. Apply one shared
  // floor here so a route cannot accidentally turn an empty/read-only API key
  // into write authority by omitting its own permission check.
  const authorization = authorizeProtocolRequest(authenticated, request);
  if (!authorization.allowed) return authorization;

  // auth_strength is emitted by the SECURITY DEFINER auth RPC from the
  // server-controlled api_keys record. It is deliberately top-level and is
  // never accepted from the request body or the entity projection.
  return authenticated;
}
