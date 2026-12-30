/**
 * EP Standardized Error Responses
 *
 * Every API route should use these instead of ad-hoc error JSON.
 * Consistent shape means clients can parse errors reliably.
 *
 * Shape (RFC 7807 Problem Details):
 *   { type: string, title: string, status: number, detail: string, ...extras }
 *
 * Backward compatibility:
 *   The response still carries `status` (number) and human-readable `detail`,
 *   matching the fields clients already rely on. The RFC 7807 envelope adds
 *   `type` and `title` without breaking existing integrations.
 *
 * @license Apache-2.0
 */

import { NextResponse } from 'next/server';
import { logger } from './logger.js';

/**
 * Canonical EP error response — RFC 7807 Problem Details.
 * Every route MUST use this for error responses.
 */
export function epProblem(
  status: number,
  code: string,
  detail?: string | null,
  extras: Record<string, unknown> = {},
): NextResponse {
  return NextResponse.json({
    type: `https://emiliaprotocol.ai/errors/${code}`,
    title: code.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
    status,
    detail,
    ...extras,
  }, { status });
}

/**
 * Error response for a failed datastore operation.
 *
 * The raw error (e.g. a Postgres/PostgREST error, which can carry table names,
 * column names, constraint identifiers, and internal SQL detail) is logged
 * server-side ONLY. The client receives a stable, opaque code + generic detail
 * — never the underlying `error.message`. Echoing raw DB errors is an
 * information-disclosure vector (LOW audit finding); this closes it in one
 * reviewed place so every read/query route scrubs identically.
 *
 * @param status HTTP status (typically 500)
 * @param code stable machine code (e.g. 'audit_query_failed')
 * @param error the raw error object to log (NOT returned to the client)
 * @param logContext a route/operation tag for the server log line
 */
export function epDbError(
  status: number,
  code: string,
  error: unknown,
  logContext?: string | null,
): NextResponse {
  const err = error as { message?: string; detail?: string; details?: string; code?: string } | null | undefined;
  logger.error(`[${logContext || code}] datastore error`, {
    code,
    message: err?.message ?? String(error),
    // supabase-js puts the reason of an unreachable database in `details`, with
    // an empty code. Beside a real SQL code, `details` can quote row values.
    detail: err?.detail ?? (err?.code ? null : err?.details) ?? null,
    dbCode: err?.code ?? null,
  });
  return epProblem(status, code, 'The request could not be completed due to a server-side error.');
}

/**
 * True when a lookup by a caller's value failed. Postgres refusing the value
 * itself (SQLSTATE class 22, such as text where the column holds UUIDs) is not
 * a failure: no row can match that value, so the caller is told "not found".
 */
export function lookupFailed(error: unknown): boolean {
  return Boolean(error) && !String((error as { code?: unknown }).code ?? '').startsWith('22');
}

// Common errors — now backed by epProblem
export const EP_ERRORS = {
  NOT_FOUND: (what = 'Entity'): NextResponse => epProblem(404, 'not_found', `${what} not found`),
  UNAUTHORIZED: (): NextResponse => epProblem(401, 'unauthorized', 'Missing or invalid API key. Provide a valid key in the Authorization header. See the API reference for details.'),
  FORBIDDEN: (reason?: string | null): NextResponse => epProblem(403, 'forbidden', reason || 'Forbidden'),
  BAD_REQUEST: (reason?: string | null): NextResponse => epProblem(400, 'bad_request', reason),
  CONFLICT: (reason?: string | null, details?: unknown): NextResponse => epProblem(409, 'conflict', reason, details ? { details } : {}),
  RATE_LIMITED: (): NextResponse => epProblem(429, 'rate_limited', 'Rate limit exceeded. Try again later.'),
  INTERNAL: (): NextResponse => epProblem(500, 'internal_error', 'Internal server error'),
  // The key could not be looked up (authenticateRequest() answers status 503).
  // Never report that as an invalid key: the caller would replace one that works.
  AUTH_UNAVAILABLE: (): NextResponse => epProblem(503, 'auth_service_unavailable', 'Authentication service unavailable'),
  // Trust data could not be read (TrustEvaluationError). Never report that as a
  // missing entity: nobody knows whether it is missing.
  TRUST_UNAVAILABLE: (): NextResponse => epProblem(503, 'trust_evaluation_unavailable', 'Trust evaluation is temporarily unavailable. Try again later.'),
  GONE: (reason?: string | null): NextResponse => epProblem(410, 'gone', reason),
};

/**
 * Thrown when nobody could look an API key up. Routes answer
 * EP_ERRORS.AUTH_UNAVAILABLE(); a route that forgets to still refuses the caller.
 */
export class AuthUnavailableError extends Error {
  constructor(cause: unknown) {
    super('Authentication service unavailable', { cause });
    this.name = 'AuthUnavailableError';
  }
}

// ── Trust-critical error classes ─────────────────────────────────────────────
// These are thrown (not returned) when trust-bearing operations fail.
// Trust-critical paths MUST fail closed — never degrade gracefully.

/**
 * Thrown when a trust-bearing write operation fails.
 * Covers: receipt creation, commit storage, dispute filing/resolution,
 * trust profile materialization, delegation creation.
 */
export class ProtocolWriteError extends Error {
  status: number;
  code: string;

  constructor(
    message: string,
    { status = 500, code = 'PROTOCOL_WRITE_FAILED', cause = null }: { status?: number; code?: string; cause?: unknown } = {},
  ) {
    super(message);
    this.name = 'ProtocolWriteError';
    this.status = status;
    this.code = code;
    if (cause) this.cause = cause;
  }
}

/** Codes of protocolWrite() whose message is written for the caller. */
const MESSAGE_FOR_CALLER = new Set(['VALIDATION_ERROR', 'ABUSE_DETECTED', 'EVENT_PERSISTENCE_FAILED']);

/**
 * The HTTP answer to an error that protocolWrite() threw, with the status that
 * docs/api/ERRORS.md gives it. The message of other errors can carry details of
 * the database, so the caller gets only the code.
 */
export function protocolWriteProblem(err: unknown, action: string): NextResponse {
  if (!(err instanceof ProtocolWriteError)) return EP_ERRORS.INTERNAL();
  return epProblem(err.status, err.code.toLowerCase(),
    MESSAGE_FOR_CALLER.has(err.code) ? err.message : `${action} failed`);
}

/**
 * Thrown when a canonical trust evaluation fails in a context where
 * it must not be skipped (e.g. commit issuance, policy gating).
 * Covers: establishment lookup failure, score recomputation failure,
 * continuity lookup failure when trust decision depends on it.
 */
export class TrustEvaluationError extends Error {
  status: number;
  code: string;

  constructor(
    message: string,
    { status = 500, code = 'TRUST_EVALUATION_FAILED', cause = null }: { status?: number; code?: string; cause?: unknown } = {},
  ) {
    super(message);
    this.name = 'TrustEvaluationError';
    this.status = status;
    this.code = code;
    if (cause) this.cause = cause;
  }
}
