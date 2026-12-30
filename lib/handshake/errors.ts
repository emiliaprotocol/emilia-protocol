/**
 * EP Handshake — Error class and typed error codes.
 *
 * Machine-readable error builders for handshake operations.
 *
 * @license Apache-2.0
 */

import { lookupFailed } from '@/lib/errors';

export class HandshakeError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number = 400, code: string = 'HANDSHAKE_ERROR') {
    super(message);
    this.name = 'HandshakeError';
    this.status = status;
    this.code = code;
  }
}

/**
 * A read that failed. Nobody knows what the record holds, so it is answered with
 * 503, never as missing. The logger writes the cause. A value that the database
 * refuses (SQLSTATE class 22) is no outage and stays 500.
 */
export function unreadable(what: string, cause: { message?: string; code?: string }): HandshakeError {
  const status = lookupFailed(cause) ? 503 : 500;
  const error = new HandshakeError(`Failed to ${what}: ${cause.message}`, status, 'DB_ERROR');
  error.cause = cause;
  return error;
}
