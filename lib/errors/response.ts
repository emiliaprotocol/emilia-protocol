/**
 * EP Standardized Error Response Builder
 *
 * Builds RFC 7807 Problem Details responses from the unified error taxonomy.
 * Routes should import `epError` from here and pass a code from EP_ERROR_CODES
 * instead of constructing ad-hoc error payloads.
 *
 * Shape emitted:
 *   {
 *     error: {
 *       code:      "EP-3001",
 *       message:   "Handshake not found",
 *       detail:    "No handshake with id abc-123",  // optional
 *       timestamp: "2025-05-01T12:00:00.000Z"
 *     }
 *   }
 *
 * The outer `error` envelope matches common API conventions and makes it easy
 * for clients to distinguish success from failure at the top level.
 *
 * Backward compatibility:
 *   The previous `epProblem()` function in lib/errors.js is still available
 *   for routes that have not migrated. New code should use this builder.
 *
 * @license Apache-2.0
 */

import { NextResponse } from 'next/server';
import { EP_ERROR_CODES } from './taxonomy.js';

/** Shape of an entry from EP_ERROR_CODES (lib/errors/taxonomy.ts). */
export interface EPErrorCode {
  code: string;
  status: number;
  message: string;
}

/**
 * Build a standardized EP error response.
 *
 * @param errorCode  An entry from EP_ERROR_CODES (must have code, status, message).
 * @param detail  Optional human-readable detail for this specific occurrence.
 * @param extras  Optional additional fields merged into the error body
 *                (e.g. { field: 'entity_id' } for validation errors).
 */
export function epError(
  errorCode: EPErrorCode,
  detail: string | null = null,
  extras: Record<string, unknown> | null = null,
): NextResponse {
  return NextResponse.json({
    error: {
      code: errorCode.code,
      message: errorCode.message,
      ...(detail && { detail }),
      ...(extras && extras),
      timestamp: new Date().toISOString(),
    },
  }, { status: errorCode.status });
}

/** What the caller did wrong, by the status of the HandshakeError. */
const HANDSHAKE_REFUSALS: Readonly<Record<number, EPErrorCode>> = {
  400: EP_ERROR_CODES.INVALID_INPUT,
  403: EP_ERROR_CODES.FORBIDDEN,
  409: EP_ERROR_CODES.INVALID_STATE,
};

/**
 * The response to a HandshakeError that is the caller's mistake, or to an input
 * that cannot be recorded. Null for any other error: its message can come from
 * the database, so the route logs it and answers INTERNAL.
 */
export function epHandshakeRefusal(err: any): NextResponse | null {
  // An input that cannot be recorded is the caller's mistake as well, and its
  // message names the field.
  const refused = err?.name === 'HandshakeError'
    || (err?.name === 'ProtocolWriteError' && err.code === 'VALIDATION_ERROR' && err.status === 400);
  const errorCode = refused ? HANDSHAKE_REFUSALS[err.status] : undefined;
  return errorCode ? epError(errorCode, err.message) : null;
}

/**
 * Build an EP error response for a missing required field.
 * Convenience wrapper that fills in the field name as detail.
 *
 * @param fieldName  The name of the missing field.
 */
export function epMissingField(fieldName: string): NextResponse {
  // Re-uses EP-2002 MISSING_REQUIRED with specific detail
  return epError(
    { code: 'EP-2002', status: 400, message: 'Missing required field' },
    `Missing required field: ${fieldName}`,
    { field: fieldName },
  );
}
