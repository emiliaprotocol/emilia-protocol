// WRITE DISCIPLINE: This file is authorized to use getServiceClient() for
// trust-bearing writes. Route handlers MUST use getGuardedClient() from
// lib/write-guard.js, which blocks mutations on trust tables at runtime.

/**
 * Protocol Write — Single choke point for all trust-changing state transitions.
 *
 * Every trust-changing write in EMILIA must flow through this function.
 * It enforces: validation → evaluation → authorization → idempotency →
 * persist event → materialize projection → emit telemetry.
 *
 * This module WRAPS the existing canonical functions (canonical-writer.js,
 * commit.js) — it does not replace them. The canonical functions remain
 * the implementation details; this module adds the unified enforcement layer.
 *
 * Existing code that calls canonical functions directly continues to work
 * for backward compatibility. New code should use protocolWrite().
 *
 * @license Apache-2.0
 */

import crypto from 'crypto';
import { getServiceClient } from '@/lib/supabase';
import { resolveActorRef } from '@/lib/actor';
import { sha256 } from '@/lib/crypto';
import { canonicalizeFinite } from '@/lib/canonical-json';
import {
  canonicalSubmitReceipt,
  canonicalSubmitAutoReceipt,
  canonicalBilateralConfirm,
  canonicalFileDispute,
  canonicalResolveDispute,
  canonicalRespondDispute,
  canonicalAppealDispute,
  canonicalResolveAppeal,
  canonicalWithdrawDispute,
  canonicalFileReport,
} from '@/lib/canonical-writer';
import {
  issueCommit,
  verifyCommit,
  revokeCommit,
} from '@/lib/commit';
import {
  hasPermission,
  checkAbuse,
  validateTransition,
  DISPUTE_STATES,
} from '@/lib/procedural-justice';
import { ProtocolWriteError } from '@/lib/errors';
import { logger } from './logger.js';
// Handshake handlers are loaded lazily to avoid circular imports.
// Each handler delegates to the internal _handle* function (not the
// public API) to avoid protocol-write recursion.

/**
 * A protocol command. `input` and `actor` are intentionally loose: their
 * shape is entirely command-type-dependent (receipt input, commit input,
 * dispute input, ...) and is validated per-type by VALIDATORS below, not by
 * a static type.
 */
export interface ProtocolCommand {
  type: string;
  input?: any;
  actor?: any;
  requestMeta?: { role?: string; source?: string; [key: string]: unknown };
}

/** Appends the event of the current run. A handler may call it before it changes state. */
type RecordEvent = (aggregateId: string) => Promise<void>;

/** What a handler hands back to protocolWrite(). */
interface HandlerResult {
  result: any;
  aggregateId: string;
  /** The answer of a check. Its event holds this instead of the input. */
  _answer?: Record<string, unknown>;
  /** The event is already stored, in one transaction with the change. */
  _protocolEventWritten?: boolean;
  /** Nothing happened that an event could record. */
  _skipProtocolEvent?: boolean;
}

// ── Command Type Constants ──────────────────────────────────────────────────

/**
 * @typedef {Object} CommandTypes
 * @property {string} SUBMIT_RECEIPT - Submit a new trust receipt
 * @property {string} CONFIRM_RECEIPT - Bilateral confirmation of a receipt
 * @property {string} ISSUE_COMMIT - Issue a new trust commit
 * @property {string} VERIFY_COMMIT - Verify an existing commit
 * @property {string} REVOKE_COMMIT - Revoke a commit with reason
 * @property {string} FILE_DISPUTE - File a dispute against a receipt
 * @property {string} RESOLVE_DISPUTE - Resolve an open dispute
 * @property {string} FILE_REPORT - File a trust report
 * @property {string} RESPOND_DISPUTE - Respond to a dispute
 * @property {string} APPEAL_DISPUTE - Appeal a resolved dispute
 * @property {string} RESOLVE_APPEAL - Resolve a dispute appeal
 * @property {string} WITHDRAW_DISPUTE - Withdraw a filed dispute
 * @property {string} SUBMIT_AUTO_RECEIPT - Submit an automated trust receipt
 * @property {string} INITIATE_HANDSHAKE - Initiate a new EP handshake
 * @property {string} ADD_PRESENTATION - Add a presentation to a handshake
 * @property {string} VERIFY_HANDSHAKE - Verify a handshake
 * @property {string} REVOKE_HANDSHAKE - Revoke a handshake
 * @property {string} SIGNOFF_CHALLENGE_ISSUE - Issue a signoff challenge
 * @property {string} SIGNOFF_CHALLENGE_VIEW - Mark a signoff challenge as viewed
 * @property {string} SIGNOFF_ATTEST - Attest to a signoff challenge
 * @property {string} SIGNOFF_DENY - Deny a signoff challenge
 * @property {string} SIGNOFF_CONSUME - Consume an approved signoff
 * @property {string} SIGNOFF_CHALLENGE_REVOKE - Revoke a signoff challenge
 * @property {string} SIGNOFF_ATTESTATION_REVOKE - Revoke a signoff attestation
 * @property {string} SIGNOFF_CHALLENGE_EXPIRE - Expire a signoff challenge
 * @property {string} SIGNOFF_ATTESTATION_EXPIRE - Expire a signoff attestation
 * @property {string} CONSUME_HANDSHAKE_BINDING - Consume a handshake binding
 * @property {string} EXPIRE_RECEIPTS - Expire stale receipts (cron)
 * @property {string} ESCALATE_DISPUTES - Escalate overdue disputes (cron)
 * @property {string} EXPIRE_CONTINUITY_CLAIMS - Expire stale continuity claims (cron)
 * @property {string} EYE_RECORD_OBSERVATION - Record an EYE observation
 * @property {string} EYE_ISSUE_ADVISORY - Issue an EYE advisory
 * @property {string} EYE_CREATE_SUPPRESSION - Create an EYE suppression rule
 * @property {string} EYE_REVOKE_SUPPRESSION - Revoke an EYE suppression rule
 */

export const COMMAND_TYPES = {
  SUBMIT_RECEIPT: 'submit_receipt',
  CONFIRM_RECEIPT: 'confirm_receipt',
  ISSUE_COMMIT: 'issue_commit',
  VERIFY_COMMIT: 'verify_commit',
  REVOKE_COMMIT: 'revoke_commit',
  FILE_DISPUTE: 'file_dispute',
  RESOLVE_DISPUTE: 'resolve_dispute',
  FILE_REPORT: 'file_report',
  RESPOND_DISPUTE: 'respond_dispute',
  APPEAL_DISPUTE: 'appeal_dispute',
  RESOLVE_APPEAL: 'resolve_appeal',
  WITHDRAW_DISPUTE: 'withdraw_dispute',
  SUBMIT_AUTO_RECEIPT: 'submit_auto_receipt',
  INITIATE_HANDSHAKE: 'initiate_handshake',
  ADD_PRESENTATION: 'add_presentation',
  VERIFY_HANDSHAKE: 'verify_handshake',
  REVOKE_HANDSHAKE: 'revoke_handshake',
  SIGNOFF_CHALLENGE_ISSUE: 'signoff_challenge_issue',
  SIGNOFF_CHALLENGE_VIEW: 'signoff_challenge_view',
  SIGNOFF_ATTEST: 'signoff_attest',
  SIGNOFF_DENY: 'signoff_deny',
  SIGNOFF_CONSUME: 'signoff_consume',
  SIGNOFF_CHALLENGE_REVOKE: 'signoff_challenge_revoke',
  SIGNOFF_ATTESTATION_REVOKE: 'signoff_attestation_revoke',
  SIGNOFF_CHALLENGE_EXPIRE: 'signoff_challenge_expire',
  SIGNOFF_ATTESTATION_EXPIRE: 'signoff_attestation_expire',
  CONSUME_HANDSHAKE_BINDING: 'consume_handshake_binding',
  EXPIRE_RECEIPTS: 'expire_receipts',
  ESCALATE_DISPUTES: 'escalate_disputes',
  EXPIRE_CONTINUITY_CLAIMS: 'expire_continuity_claims',
  EYE_RECORD_OBSERVATION: 'eye_record_observation',
  EYE_ISSUE_ADVISORY: 'eye_issue_advisory',
  EYE_CREATE_SUPPRESSION: 'eye_create_suppression',
  EYE_REVOKE_SUPPRESSION: 'eye_revoke_suppression',
} as const;

const VALID_COMMAND_TYPES: Set<string> = new Set(Object.values(COMMAND_TYPES));

// ── Aggregate Type Mapping ──────────────────────────────────────────────────

const COMMAND_TO_AGGREGATE = {
  [COMMAND_TYPES.SUBMIT_RECEIPT]: 'receipt',
  [COMMAND_TYPES.CONFIRM_RECEIPT]: 'receipt',
  [COMMAND_TYPES.ISSUE_COMMIT]: 'commit',
  [COMMAND_TYPES.VERIFY_COMMIT]: 'commit',
  [COMMAND_TYPES.REVOKE_COMMIT]: 'commit',
  [COMMAND_TYPES.FILE_DISPUTE]: 'dispute',
  [COMMAND_TYPES.RESOLVE_DISPUTE]: 'dispute',
  [COMMAND_TYPES.FILE_REPORT]: 'report',
  [COMMAND_TYPES.RESPOND_DISPUTE]: 'dispute',
  [COMMAND_TYPES.APPEAL_DISPUTE]: 'dispute',
  [COMMAND_TYPES.RESOLVE_APPEAL]: 'dispute',
  [COMMAND_TYPES.WITHDRAW_DISPUTE]: 'dispute',
  [COMMAND_TYPES.SUBMIT_AUTO_RECEIPT]: 'receipt',
  [COMMAND_TYPES.INITIATE_HANDSHAKE]: 'handshake',
  [COMMAND_TYPES.ADD_PRESENTATION]: 'handshake',
  [COMMAND_TYPES.VERIFY_HANDSHAKE]: 'handshake',
  [COMMAND_TYPES.REVOKE_HANDSHAKE]: 'handshake',
  [COMMAND_TYPES.SIGNOFF_CHALLENGE_ISSUE]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_CHALLENGE_VIEW]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_ATTEST]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_DENY]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_CONSUME]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_CHALLENGE_REVOKE]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_ATTESTATION_REVOKE]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_CHALLENGE_EXPIRE]: 'signoff',
  [COMMAND_TYPES.SIGNOFF_ATTESTATION_EXPIRE]: 'signoff',
  [COMMAND_TYPES.CONSUME_HANDSHAKE_BINDING]: 'handshake',
  [COMMAND_TYPES.EXPIRE_RECEIPTS]: 'receipt',
  [COMMAND_TYPES.ESCALATE_DISPUTES]: 'dispute',
  [COMMAND_TYPES.EXPIRE_CONTINUITY_CLAIMS]: 'continuity',
  [COMMAND_TYPES.EYE_RECORD_OBSERVATION]: 'eye',
  [COMMAND_TYPES.EYE_ISSUE_ADVISORY]: 'eye',
  [COMMAND_TYPES.EYE_CREATE_SUPPRESSION]: 'eye',
  [COMMAND_TYPES.EYE_REVOKE_SUPPRESSION]: 'eye',
};

// ── ProtocolWriteError is imported from '@/lib/errors' ──────────────────────
// Re-export for backward compatibility with consumers that import from this module.
export { ProtocolWriteError };

// ── Crypto Helpers ──────────────────────────────────────────────────────────

/** True if a string or a member name in the value holds the character U+0000. */
function holdsNul(value: unknown): boolean {
  if (typeof value === 'string') return value.includes('\u0000');
  if (Array.isArray(value)) return value.some(holdsNul);
  if (value !== null && typeof value === 'object') {
    return Object.entries(value).some(([name, member]) => name.includes('\u0000') || holdsNul(member));
  }
  return false;
}

/**
 * The canonical form of a command: the same command from the same actor is the
 * same text, whatever the insertion order of its keys. An input may carry
 * decimals: a rating, an amount.
 *
 * @throws {ProtocolWriteError} 400 if the input could not be recorded exactly
 */
function canonicalCommand(command: ProtocolCommand): string {
  const authority = resolveAuthority(command);
  // PostgreSQL stores no U+0000 in JSON, so the event could not hold this input.
  if (holdsNul(command.input)) {
    throw new ProtocolWriteError(
      'input cannot be recorded exactly: it holds the character U+0000',
      { code: 'VALIDATION_ERROR', status: 400 },
    );
  }
  try {
    return canonicalizeFinite({
      command_type: command.type,
      actor_authority_id: authority.id,
      actor_role: authority.role,
      actor_source: authority.source,
      input: command.input ?? null,
    });
  } catch (error: any) {
    // For example a whole number above 2^53, which has already lost digits. The
    // cause names the field.
    throw new ProtocolWriteError(
      `input cannot be recorded exactly: ${error.cause?.message ?? error.message}`,
      { code: 'VALIDATION_ERROR', status: 400, cause: error },
    );
  }
}

/**
 * Compute an idempotency key from the command.
 * Same command type + same actor + same input = same key.
 *
 * @param {{ type: string, actor: string|object, input: object }} command - The protocol command
 * @returns {string} Hex-encoded SHA-256 hash used as idempotency key
 */
function computeIdempotencyKey(command: ProtocolCommand): string {
  return sha256(canonicalCommand(command));
}

// ── Idempotency Cache ───────────────────────────────────────────────────────
// In memory, one per server process. Entries expire after 10 minutes.

/**
 * Commands that may be answered from the cache: an identical retry gets the
 * first result back instead of running the write a second time. Every other
 * command runs on every call, so a new command is not cached until it is added
 * here.
 *
 * Only add a command whose first result stays the right answer to a retry. Not
 * listed, because their answer depends on the state at the time of the call:
 *   - checks (see CHECKS): what was good a minute ago may since have been
 *     revoked, used or expired;
 *   - issue_commit: every request is evaluated again, because the trust in the
 *     entity may have changed and the first commit may be used or revoked;
 *   - one-time uses (signoff_consume, consume_handshake_binding): a repeat has
 *     to be refused;
 *   - submit_receipt, submit_auto_receipt, initiate_handshake: each finds what
 *     an earlier identical request made by its own key, in the database;
 *   - add_presentation, file_dispute, signoff_challenge_issue, signoff_attest:
 *     what the first request made may since have been withdrawn, denied or
 *     revoked, and while it stands the repeat is a conflict.
 */
const IDEMPOTENT_COMMANDS: ReadonlySet<string> = new Set([
  COMMAND_TYPES.CONFIRM_RECEIPT,
  COMMAND_TYPES.REVOKE_COMMIT,
  COMMAND_TYPES.RESOLVE_DISPUTE,
  COMMAND_TYPES.FILE_REPORT,
  COMMAND_TYPES.RESPOND_DISPUTE,
  COMMAND_TYPES.APPEAL_DISPUTE,
  COMMAND_TYPES.RESOLVE_APPEAL,
  COMMAND_TYPES.WITHDRAW_DISPUTE,
  COMMAND_TYPES.REVOKE_HANDSHAKE,
  COMMAND_TYPES.SIGNOFF_DENY,
  COMMAND_TYPES.SIGNOFF_CHALLENGE_REVOKE,
  COMMAND_TYPES.SIGNOFF_ATTESTATION_REVOKE,
  COMMAND_TYPES.SIGNOFF_CHALLENGE_EXPIRE,
  COMMAND_TYPES.SIGNOFF_ATTESTATION_EXPIRE,
  COMMAND_TYPES.EXPIRE_RECEIPTS,
  COMMAND_TYPES.ESCALATE_DISPUTES,
  COMMAND_TYPES.EXPIRE_CONTINUITY_CLAIMS,
  COMMAND_TYPES.EYE_RECORD_OBSERVATION,
  COMMAND_TYPES.EYE_ISSUE_ADVISORY,
  COMMAND_TYPES.EYE_CREATE_SUPPRESSION,
  COMMAND_TYPES.EYE_REVOKE_SUPPRESSION,
]);

/**
 * Commands that only answer a question. They run on every call, and their event
 * holds the answer, never what the caller sent along.
 */
const CHECKS: ReadonlySet<string> = new Set([
  COMMAND_TYPES.VERIFY_COMMIT,
  COMMAND_TYPES.VERIFY_HANDSHAKE,
  COMMAND_TYPES.SIGNOFF_CHALLENGE_VIEW,
]);

/**
 * Event key of a check. Anyone may repeat a check as often as they like, so the
 * same answer to the same actor is one event per hour: the key is unique in
 * protocol_events. A changed answer or a new hour has a key of its own.
 */
function answerKey(commandType: string, actorId: string, aggregateId: string, answer: Record<string, unknown>): string {
  const hour = new Date().toISOString().slice(0, 'YYYY-MM-DDTHH'.length);
  return sha256(canonicalizeFinite([commandType, actorId, aggregateId, answer, hour]));
}

interface IdempotencyCacheEntry {
  result: any;
  timestamp: number;
}

const _idempotencyCache = new Map<string, IdempotencyCacheEntry>();
const IDEMPOTENCY_TTL_MS = 10 * 60 * 1000;

function checkIdempotencyCache(key: string): any {
  const cached = _idempotencyCache.get(key);
  if (!cached) return null;
  if (Date.now() - cached.timestamp > IDEMPOTENCY_TTL_MS) {
    _idempotencyCache.delete(key);
    return null;
  }
  return cached.result;
}

function setIdempotencyCache(key: string, result: any): void {
  _idempotencyCache.set(key, { result, timestamp: Date.now() });
  // Evict oldest entry when cache exceeds 10,000 entries (matches commit.js nonce cache bound)
  if (_idempotencyCache.size > 10000) {
    const firstKey = _idempotencyCache.keys().next().value;
    _idempotencyCache.delete(firstKey);
  }
}

// ── Protocol Event Builder ──────────────────────────────────────────────────

export interface ProtocolEvent {
  event_id: string;
  aggregate_type: string;
  aggregate_id: string;
  command_type: string;
  parent_event_hash: string | null;
  payload_json: any;
  payload_hash: string;
  actor_authority_id: string;
  idempotency_key: string;
  created_at: string;
}

/**
 * Build a protocol event record for the append-only event log.
 *
 * @param {object} params
 * @param {string} params.aggregateType - The aggregate type (e.g. 'receipt', 'commit', 'dispute', 'report', 'handshake', 'signoff')
 * @param {string} params.aggregateId - The entity's ID for this aggregate
 * @param {string} params.commandType - The command that produced this event
 * @param {object} params.payload - The canonical payload to hash
 * @param {string} params.actorAuthorityId - Who performed the action
 * @param {string} params.idempotencyKey - Computed idempotency key
 * @param {string|null} [params.parentEventHash=null] - Hash of previous event for this aggregate
 * @returns {ProtocolEvent} Protocol event record ready for insertion
 */
function buildProtocolEvent({
  aggregateType,
  aggregateId,
  commandType,
  payload,
  actorAuthorityId,
  idempotencyKey,
  parentEventHash = null,
}: {
  aggregateType: string;
  aggregateId: string;
  commandType: string;
  payload: any;
  actorAuthorityId: string;
  idempotencyKey: string;
  parentEventHash?: string | null;
}): ProtocolEvent {
  const canonicalPayload = canonicalizeFinite(payload);
  return {
    event_id: crypto.randomUUID(),
    aggregate_type: aggregateType,
    aggregate_id: aggregateId,
    command_type: commandType,
    parent_event_hash: parentEventHash,
    payload_json: payload,
    payload_hash: sha256(canonicalPayload),
    actor_authority_id: actorAuthorityId,
    idempotency_key: idempotencyKey,
    created_at: new Date().toISOString(),
  };
}

// ── Telemetry ───────────────────────────────────────────────────────────────

/**
 * Emit telemetry for a protocol write. Fire-and-forget.
 * Structured for observability pipelines (OpenTelemetry, Vercel, etc.)
 *
 * @param {ProtocolEvent} event - The persisted protocol event
 * @param {{ type: string, actor: string|object }} command - The original command
 * @param {number} durationMs - Wall-clock duration of the entire write pipeline in milliseconds
 * @returns {void}
 */
function emitTelemetry(event: ProtocolEvent, command: ProtocolCommand, durationMs: number): void {
  try {
    // Structured telemetry — emitted via logger so it appears as a top-level JSON
    // entry in production log aggregators (Datadog, CloudWatch, Loki) rather than
    // a nested string. The _ep_telemetry flag lets dashboards filter write-path
    // latency entries separately from error logs.
    logger.info('protocol-write telemetry', {
      _ep_telemetry: true,
      event_id: event.event_id,
      command_type: command.type,
      aggregate_type: event.aggregate_type,
      aggregate_id: event.aggregate_id,
      // Log the resolved actor id, never the raw actor object. Callers pass the
      // full authenticated entity row as command.actor; emitting it whole put
      // PII (and, before migration 125, sealed key material) into telemetry with
      // only name-pattern log redaction as a backstop. The id is all telemetry needs.
      actor: resolveActorRef(command.actor),
      duration_ms: durationMs,
      timestamp: event.created_at,
    });
  } catch {
    // Telemetry must never crash the write path
  }
}

// ── Command Validators ──────────────────────────────────────────────────────

const VALIDATORS: Record<string, (command: ProtocolCommand) => void> = {
  [COMMAND_TYPES.SUBMIT_RECEIPT](command: ProtocolCommand) {
    const { input, actor } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.entity_id) throw new ProtocolWriteError('input.entity_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!actor) throw new ProtocolWriteError('actor is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SUBMIT_AUTO_RECEIPT](command: ProtocolCommand) {
    const { input, actor } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.entity_id) throw new ProtocolWriteError('input.entity_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!actor) throw new ProtocolWriteError('actor is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.CONFIRM_RECEIPT](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.receipt_id) throw new ProtocolWriteError('input.receipt_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.confirming_entity_id) throw new ProtocolWriteError('input.confirming_entity_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (typeof input.confirm !== 'boolean') throw new ProtocolWriteError('input.confirm must be a boolean', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.ISSUE_COMMIT](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.entity_id) throw new ProtocolWriteError('input.entity_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.action_type) throw new ProtocolWriteError('input.action_type is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.VERIFY_COMMIT](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.commit_id) throw new ProtocolWriteError('input.commit_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.REVOKE_COMMIT](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.commit_id) throw new ProtocolWriteError('input.commit_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.reason) throw new ProtocolWriteError('input.reason is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.FILE_DISPUTE](command: ProtocolCommand) {
    const { input, actor } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.receipt_id) throw new ProtocolWriteError('input.receipt_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.reason) throw new ProtocolWriteError('input.reason is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!actor) throw new ProtocolWriteError('actor is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.RESOLVE_DISPUTE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.dispute_id) throw new ProtocolWriteError('input.dispute_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.resolution) throw new ProtocolWriteError('input.resolution is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.rationale) throw new ProtocolWriteError('input.rationale is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.operator_id) throw new ProtocolWriteError('input.operator_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.FILE_REPORT](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.entity_id) throw new ProtocolWriteError('input.entity_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.report_type) throw new ProtocolWriteError('input.report_type is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.RESPOND_DISPUTE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.dispute_id) throw new ProtocolWriteError('input.dispute_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.responder_id) throw new ProtocolWriteError('input.responder_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.response) throw new ProtocolWriteError('input.response is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.APPEAL_DISPUTE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.dispute_id) throw new ProtocolWriteError('input.dispute_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.reason || input.reason.length < 10) throw new ProtocolWriteError('input.reason is required and must be at least 10 characters', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.RESOLVE_APPEAL](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.dispute_id) throw new ProtocolWriteError('input.dispute_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.resolution) throw new ProtocolWriteError('input.resolution is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.rationale) throw new ProtocolWriteError('input.rationale is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.operator_id) throw new ProtocolWriteError('input.operator_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.WITHDRAW_DISPUTE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.dispute_id) throw new ProtocolWriteError('input.dispute_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.INITIATE_HANDSHAKE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.mode) throw new ProtocolWriteError('input.mode is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.policy_id) throw new ProtocolWriteError('input.policy_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.parties || !Array.isArray(input.parties) || input.parties.length === 0) {
      throw new ProtocolWriteError('input.parties must be a non-empty array', { code: 'VALIDATION_ERROR', status: 400 });
    }
  },

  [COMMAND_TYPES.ADD_PRESENTATION](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.handshake_id) throw new ProtocolWriteError('input.handshake_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.party_role) throw new ProtocolWriteError('input.party_role is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.presentation_hash) throw new ProtocolWriteError('input.presentation_hash is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.VERIFY_HANDSHAKE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.handshake_id) throw new ProtocolWriteError('input.handshake_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.REVOKE_HANDSHAKE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.handshake_id) throw new ProtocolWriteError('input.handshake_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.reason) throw new ProtocolWriteError('input.reason is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  // ── Signoff validators ──────────────────────────────────────────────────

  [COMMAND_TYPES.SIGNOFF_CHALLENGE_ISSUE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.handshakeId) throw new ProtocolWriteError('input.handshakeId is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.bindingHash) throw new ProtocolWriteError('input.bindingHash is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.expiresAt) throw new ProtocolWriteError('input.expiresAt is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_CHALLENGE_VIEW](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.challenge_id) throw new ProtocolWriteError('input.challenge_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_ATTEST](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.challengeId) throw new ProtocolWriteError('input.challengeId is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.humanEntityRef) throw new ProtocolWriteError('input.humanEntityRef is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.authMethod) throw new ProtocolWriteError('input.authMethod is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.assuranceLevel) throw new ProtocolWriteError('input.assuranceLevel is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.channel) throw new ProtocolWriteError('input.channel is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.ceremonyEvidenceId) throw new ProtocolWriteError('input.ceremonyEvidenceId is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_DENY](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.challengeId) throw new ProtocolWriteError('input.challengeId is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.reason) throw new ProtocolWriteError('input.reason is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_CONSUME](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.signoffId) throw new ProtocolWriteError('input.signoffId is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.executionRef) throw new ProtocolWriteError('input.executionRef is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_CHALLENGE_REVOKE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.challenge_id) throw new ProtocolWriteError('input.challenge_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.reason) throw new ProtocolWriteError('input.reason is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_ATTESTATION_REVOKE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.attestation_id) throw new ProtocolWriteError('input.attestation_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.reason) throw new ProtocolWriteError('input.reason is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_CHALLENGE_EXPIRE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.challenge_id) throw new ProtocolWriteError('input.challenge_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.SIGNOFF_ATTESTATION_EXPIRE](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.attestation_id) throw new ProtocolWriteError('input.attestation_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  // ── Cron / lifecycle validators ─────────────────────────────────────────

  [COMMAND_TYPES.CONSUME_HANDSHAKE_BINDING](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.handshake_id) throw new ProtocolWriteError('input.handshake_id is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.binding_hash) throw new ProtocolWriteError('input.binding_hash is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.consumed_by_type) throw new ProtocolWriteError('input.consumed_by_type is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.consumed_by_id) throw new ProtocolWriteError('input.consumed_by_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.EXPIRE_RECEIPTS](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!Array.isArray(input.receipt_ids) || input.receipt_ids.length === 0) {
      throw new ProtocolWriteError('input.receipt_ids must be a non-empty array', { code: 'VALIDATION_ERROR', status: 400 });
    }
  },

  [COMMAND_TYPES.ESCALATE_DISPUTES](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!Array.isArray(input.dispute_ids) || input.dispute_ids.length === 0) {
      throw new ProtocolWriteError('input.dispute_ids must be a non-empty array', { code: 'VALIDATION_ERROR', status: 400 });
    }
  },

  [COMMAND_TYPES.EXPIRE_CONTINUITY_CLAIMS](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!Array.isArray(input.continuity_ids) || input.continuity_ids.length === 0) {
      throw new ProtocolWriteError('input.continuity_ids must be a non-empty array', { code: 'VALIDATION_ERROR', status: 400 });
    }
  },

  // ── Eye validators ─────────────────────────────────────────────────────

  [COMMAND_TYPES.EYE_RECORD_OBSERVATION](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.observation_type) throw new ProtocolWriteError('input.observation_type is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.entity_id) throw new ProtocolWriteError('input.entity_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.EYE_ISSUE_ADVISORY](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.advisory_type) throw new ProtocolWriteError('input.advisory_type is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.entity_id) throw new ProtocolWriteError('input.entity_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.EYE_CREATE_SUPPRESSION](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.rule_id) throw new ProtocolWriteError('input.rule_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },

  [COMMAND_TYPES.EYE_REVOKE_SUPPRESSION](command: ProtocolCommand) {
    const { input } = command;
    if (!input) throw new ProtocolWriteError('input is required', { code: 'VALIDATION_ERROR', status: 400 });
    if (!input.suppression_id) throw new ProtocolWriteError('input.suppression_id is required', { code: 'VALIDATION_ERROR', status: 400 });
  },
};

// ── Command Handlers ────────────────────────────────────────────────────────
// Each handler delegates to the existing canonical function and returns
// { result, aggregateId } so the protocol layer can build the event.

const HANDLERS: Record<string, (command: ProtocolCommand, recordEvent?: RecordEvent) => Promise<HandlerResult>> = {
  async [COMMAND_TYPES.SUBMIT_RECEIPT](command: ProtocolCommand) {
    const result = await canonicalSubmitReceipt(command.input, command.actor);
    return {
      result,
      aggregateId: result.receipt?.receipt_id || result.receipt?.entity_id || 'unknown',
      _skipProtocolEvent: result.deduplicated,
    };
  },

  async [COMMAND_TYPES.SUBMIT_AUTO_RECEIPT](command: ProtocolCommand) {
    const result = await canonicalSubmitAutoReceipt(command.input, command.actor);
    return {
      result,
      aggregateId: result.receipt?.receipt_id || result.receipt?.entity_id || 'unknown',
      _skipProtocolEvent: result.deduplicated,
    };
  },

  async [COMMAND_TYPES.CONFIRM_RECEIPT](command: ProtocolCommand) {
    const { receipt_id, confirming_entity_id, confirm } = command.input;
    const result = await canonicalBilateralConfirm(receipt_id, confirming_entity_id, confirm);
    return {
      result,
      aggregateId: receipt_id,
    };
  },

  async [COMMAND_TYPES.ISSUE_COMMIT](command: ProtocolCommand, recordEvent?: RecordEvent) {
    const result = await issueCommit(command.input, recordEvent);
    return {
      result,
      aggregateId: result.commit_id || 'unknown',
    };
  },

  async [COMMAND_TYPES.VERIFY_COMMIT](command: ProtocolCommand) {
    const { commit_id } = command.input;
    const result = await verifyCommit(commit_id);
    return {
      result,
      aggregateId: commit_id,
      _answer: { commit_id, valid: result.valid, status: result.status, reasons: [...result.reasons].sort() },
      // Anyone may ask about any id. An unknown one is not a commit, so there
      // is nothing to record an event about.
      _skipProtocolEvent: result.status === 'not_found',
    };
  },

  async [COMMAND_TYPES.REVOKE_COMMIT](command: ProtocolCommand) {
    const result = await revokeCommit(command.input.commit_id, command.input.reason);
    return {
      result,
      aggregateId: command.input.commit_id,
    };
  },

  async [COMMAND_TYPES.FILE_DISPUTE](command: ProtocolCommand) {
    const result = await canonicalFileDispute(command.input, command.actor);
    return {
      result,
      aggregateId: result.dispute_id || 'unknown',
    };
  },

  async [COMMAND_TYPES.RESOLVE_DISPUTE](command: ProtocolCommand) {
    const { dispute_id, resolution, rationale, operator_id } = command.input;
    const result = await canonicalResolveDispute(dispute_id, resolution, rationale, operator_id);
    return {
      result,
      aggregateId: dispute_id,
    };
  },

  async [COMMAND_TYPES.FILE_REPORT](command: ProtocolCommand) {
    const result = await canonicalFileReport(command.input);
    return {
      result,
      aggregateId: result.report_id || 'unknown',
    };
  },

  async [COMMAND_TYPES.RESPOND_DISPUTE](command: ProtocolCommand) {
    const result = await canonicalRespondDispute(
      command.input.dispute_id, command.input.responder_id, command.input.response, command.input.evidence
    );
    return {
      result,
      aggregateId: command.input.dispute_id,
    };
  },

  async [COMMAND_TYPES.APPEAL_DISPUTE](command: ProtocolCommand) {
    const result = await canonicalAppealDispute(
      command.input.dispute_id,
      { id: command.input.appealer_id || command.actor },
      command.input.reason,
      command.input.evidence
    );
    return {
      result,
      aggregateId: command.input.dispute_id,
    };
  },

  async [COMMAND_TYPES.RESOLVE_APPEAL](command: ProtocolCommand) {
    const result = await canonicalResolveAppeal(
      command.input.dispute_id, command.input.resolution, command.input.rationale, command.input.operator_id
    );
    return {
      result,
      aggregateId: command.input.dispute_id,
    };
  },

  async [COMMAND_TYPES.WITHDRAW_DISPUTE](command: ProtocolCommand) {
    const result = await canonicalWithdrawDispute(
      command.input.dispute_id,
      { id: command.input.withdrawer_id || command.actor }
    );
    return {
      result,
      aggregateId: command.input.dispute_id,
    };
  },

  async [COMMAND_TYPES.INITIATE_HANDSHAKE](command: ProtocolCommand) {
    const { _handleInitiateHandshake } = await import('@/lib/handshake/create.js');
    return _handleInitiateHandshake(command as any);
  },

  async [COMMAND_TYPES.ADD_PRESENTATION](command: ProtocolCommand) {
    const { _handleAddPresentation } = await import('@/lib/handshake/present.js');
    return _handleAddPresentation(command as any);
  },

  async [COMMAND_TYPES.VERIFY_HANDSHAKE](command: ProtocolCommand) {
    const { _handleVerifyHandshake } = await import('@/lib/handshake/verify.js');
    const handled = await _handleVerifyHandshake(command as any);
    const { outcome, reason_codes } = handled.result;
    return {
      ...handled,
      _answer: { handshake_id: handled.aggregateId, outcome, reason_codes: [...reason_codes].sort() },
    };
  },

  async [COMMAND_TYPES.REVOKE_HANDSHAKE](command: ProtocolCommand) {
    const { _handleRevokeHandshake } = await import('@/lib/handshake/finalize.js');
    return _handleRevokeHandshake(command as any);
  },

  // ── Signoff handlers ──────────────────────────────────────────────────

  async [COMMAND_TYPES.SIGNOFF_CHALLENGE_ISSUE](command: ProtocolCommand) {
    const { issueChallenge } = await import('@/lib/signoff/challenge.js');
    const result = await issueChallenge({
      handshakeId: command.input.handshakeId,
      bindingHash: command.input.bindingHash,
      expiresAt: command.input.expiresAt,
      metadata: command.input.metadata,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: result.challenge_id || 'unknown' };
  },

  async [COMMAND_TYPES.SIGNOFF_CHALLENGE_VIEW](command: ProtocolCommand) {
    // View is a read-through-write for audit logging
    const { challenge_id } = command.input;
    return { result: { challenge_id }, aggregateId: challenge_id, _answer: { challenge_id } };
  },

  async [COMMAND_TYPES.SIGNOFF_ATTEST](command: ProtocolCommand) {
    const { createAttestation } = await import('@/lib/signoff/attest.js');
    const result = await createAttestation({
      challengeId: command.input.challengeId,
      handshakeId: command.input.handshakeId,
      bindingHash: command.input.bindingHash,
      humanEntityRef: command.input.humanEntityRef,
      authMethod: command.input.authMethod,
      assuranceLevel: command.input.assuranceLevel,
      channel: command.input.channel,
      expiresAt: command.input.expiresAt,
      attestationHash: command.input.attestationHash,
      ceremonyEvidenceId: command.input.ceremonyEvidenceId,
      metadata: command.input.metadata,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: command.input.challengeId };
  },

  async [COMMAND_TYPES.SIGNOFF_DENY](command: ProtocolCommand) {
    const { denyChallenge } = await import('@/lib/signoff/deny.js');
    const result = await denyChallenge({
      challengeId: command.input.challengeId,
      reason: command.input.reason,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: command.input.challengeId };
  },

  async [COMMAND_TYPES.SIGNOFF_CONSUME](command: ProtocolCommand) {
    const { consumeSignoff } = await import('@/lib/signoff/consume.js');
    const result = await consumeSignoff({
      signoffId: command.input.signoffId,
      bindingHash: command.input.bindingHash,
      executionRef: command.input.executionRef,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: command.input.signoffId };
  },

  async [COMMAND_TYPES.SIGNOFF_CHALLENGE_REVOKE](command: ProtocolCommand) {
    const { revokeChallenge } = await import('@/lib/signoff/revoke.js');
    const result = await revokeChallenge({
      challengeId: command.input.challenge_id,
      reason: command.input.reason,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: command.input.challenge_id };
  },

  async [COMMAND_TYPES.SIGNOFF_ATTESTATION_REVOKE](command: ProtocolCommand) {
    const { revokeAttestation } = await import('@/lib/signoff/revoke.js');
    const result = await revokeAttestation({
      signoffId: command.input.attestation_id,
      reason: command.input.reason,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: command.input.attestation_id };
  },

  async [COMMAND_TYPES.SIGNOFF_CHALLENGE_EXPIRE](command: ProtocolCommand) {
    const { expireChallenge } = await import('@/lib/signoff/expire.js');
    const result = await expireChallenge({
      challengeId: command.input.challenge_id,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: command.input.challenge_id };
  },

  async [COMMAND_TYPES.SIGNOFF_ATTESTATION_EXPIRE](command: ProtocolCommand) {
    const { expireAttestation } = await import('@/lib/signoff/expire.js');
    const result = await expireAttestation({
      signoffId: command.input.attestation_id,
      actor: { entity_id: resolveActorRef(command.actor, '') },
    });
    return { result, aggregateId: command.input.attestation_id };
  },

  // ── Cron / lifecycle handlers ─────────────────────────────────────────

  async [COMMAND_TYPES.CONSUME_HANDSHAKE_BINDING](command: ProtocolCommand) {
    const { consumeHandshake } = await import('@/lib/handshake/consume.js');
    const consumption = await consumeHandshake({
      handshake_id: command.input.handshake_id,
      binding_hash: command.input.binding_hash,
      consumed_by_type: command.input.consumed_by_type,
      consumed_by_id: command.input.consumed_by_id,
      consumed_by_action: command.input.consumed_by_action ?? null,
      actor: command.actor,
    });
    return {
      result: { consumed: true, consumption },
      aggregateId: command.input.handshake_id,
    };
  },

  async [COMMAND_TYPES.EXPIRE_RECEIPTS](command: ProtocolCommand) {
    const supabase = getServiceClient();
    const { receipt_ids } = command.input;
    const now = typeof command.input.now === 'string' ? command.input.now : new Date().toISOString();
    const { data, error } = await supabase
      .from('receipts')
      .update({ bilateral_status: 'expired' })
      .in('receipt_id', receipt_ids)
      .eq('bilateral_status', 'pending_confirmation')
      .lt('confirmation_deadline', now)
      .select('receipt_id');

    if (error) {
      throw new ProtocolWriteError(
        `Failed to expire receipts: ${error.message}`,
        { code: 'EXPIRE_RECEIPTS_FAILED', status: 500 },
      );
    }
    const committedIds = Array.isArray(data) ? data.map((row) => row.receipt_id) : [];
    return {
      result: { expired: committedIds.length, receipt_ids: committedIds },
      aggregateId: committedIds[0] || receipt_ids[0],
      _skipProtocolEvent: committedIds.length === 0,
    };
  },

  async [COMMAND_TYPES.ESCALATE_DISPUTES](command: ProtocolCommand) {
    const supabase = getServiceClient();
    const { dispute_ids } = command.input;
    const now = typeof command.input.now === 'string' ? command.input.now : new Date().toISOString();
    const { data, error } = await supabase
      .from('disputes')
      .update({ status: 'under_review', updated_at: now })
      .in('dispute_id', dispute_ids)
      .eq('status', 'open')
      .lt('response_deadline', now)
      .is('responded_at', null)
      .select('dispute_id');

    if (error) {
      throw new ProtocolWriteError(
        `Failed to escalate disputes: ${error.message}`,
        { code: 'ESCALATE_DISPUTES_FAILED', status: 500 },
      );
    }
    const committedIds = Array.isArray(data) ? data.map((row) => row.dispute_id) : [];
    return {
      result: { escalated: committedIds.length, dispute_ids: committedIds },
      aggregateId: committedIds[0] || dispute_ids[0],
      _skipProtocolEvent: committedIds.length === 0,
    };
  },

  async [COMMAND_TYPES.EXPIRE_CONTINUITY_CLAIMS](command: ProtocolCommand) {
    const supabase = getServiceClient();
    const { continuity_ids } = command.input;
    const now = typeof command.input.now === 'string' ? command.input.now : new Date().toISOString();
    const { data, error } = await supabase
      .from('continuity_claims')
      .update({ status: 'expired', updated_at: now })
      .in('continuity_id', continuity_ids)
      .in('status', ['pending', 'under_challenge'])
      .lt('expires_at', now)
      .select('continuity_id');

    if (error) {
      throw new ProtocolWriteError(
        `Failed to expire continuity claims: ${error.message}`,
        { code: 'EXPIRE_CONTINUITY_FAILED', status: 500 },
      );
    }
    const committedIds = Array.isArray(data) ? data.map((row) => row.continuity_id) : [];
    return {
      result: { expired: committedIds.length, continuity_ids: committedIds },
      aggregateId: committedIds[0] || continuity_ids[0],
      _skipProtocolEvent: committedIds.length === 0,
    };
  },

  // ── Eye handlers ───────────────────────────────────────────────────────

  async [COMMAND_TYPES.EYE_RECORD_OBSERVATION](command: ProtocolCommand) {
    const { observation_type, entity_id } = command.input;
    return { result: { observation_type, entity_id, recorded: true }, aggregateId: entity_id };
  },

  async [COMMAND_TYPES.EYE_ISSUE_ADVISORY](command: ProtocolCommand) {
    const { advisory_type, entity_id } = command.input;
    return { result: { advisory_type, entity_id, issued: true }, aggregateId: entity_id };
  },

  async [COMMAND_TYPES.EYE_CREATE_SUPPRESSION](command: ProtocolCommand) {
    const { rule_id } = command.input;
    return { result: { rule_id, created: true }, aggregateId: rule_id };
  },

  async [COMMAND_TYPES.EYE_REVOKE_SUPPRESSION](command: ProtocolCommand) {
    const { suppression_id } = command.input;
    return { result: { suppression_id, revoked: true }, aggregateId: suppression_id };
  },
};

// ── Protocol Invariants ─────────────────────────────────────────────────────

/**
 * Assert protocol-level invariants that must hold for any write.
 * These are NOT business-logic validations (those are in VALIDATORS).
 * These are structural invariants of the protocol itself.
 */
function assertInvariants(command: ProtocolCommand): void {
  // Invariant 1: command must have a type
  if (!command.type) {
    throw new ProtocolWriteError('command.type is required', { code: 'INVARIANT_VIOLATION', status: 400 });
  }

  // Invariant 2: command type must be known
  if (!VALID_COMMAND_TYPES.has(command.type)) {
    throw new ProtocolWriteError(
      `Unknown command type: "${command.type}". Valid types: ${[...VALID_COMMAND_TYPES].join(', ')}`,
      { code: 'UNKNOWN_COMMAND_TYPE', status: 400 },
    );
  }

  // Invariant 3: input must be an object
  if (command.input !== null && command.input !== undefined && typeof command.input !== 'object') {
    throw new ProtocolWriteError('command.input must be an object', { code: 'INVARIANT_VIOLATION', status: 400 });
  }
}

// ── Authority Resolution ────────────────────────────────────────────────────

/**
 * Resolve the acting authority from the command.
 * Returns a normalized authority object.
 */
function resolveAuthority(command: ProtocolCommand): { id: string; role: string; source: string } {
  // actor can be a full entity object (from auth middleware) or a string ID.
  // NOTE: resolveAuthority prefers .id over .entity_id (database primary key
  // takes precedence over slug). This differs from the shared resolveActorRef()
  // utility which prefers .entity_id — the difference is intentional because
  // authority resolution must use the canonical database identifier.
  const actor = command.actor;
  const actorId = typeof actor === 'object' && actor !== null
    ? (actor.id || actor.entity_id || 'anonymous')
    : (actor || 'anonymous');

  return {
    id: actorId,
    role: command.requestMeta?.role || 'entity',
    source: command.requestMeta?.source || 'api',
  };
}

// ── Event Persistence ───────────────────────────────────────────────────────

/** Where a caller can look up what became of a change. */
const LOOK_UP: Readonly<Record<string, string>> = {
  receipt: '/api/verify/',
  commit: '/api/commit/',
  dispute: '/api/disputes/',
  handshake: '/api/handshake/',
};

/** What an event is about, and so what is lost with it. */
type EventOf = 'an answer' | 'a change to come' | 'a change that was made';

/**
 * Append a protocol event to the protocol_events table.
 * This is a HARD requirement: without its event, no command succeeds. The error
 * says what that means for the caller. A change that was stored before its event
 * stays in place, so the caller has to look it up.
 *
 * @param {ProtocolEvent} event - The protocol event record to persist
 * @param {EventOf} of - An answer is recorded once under its key, so it may already be stored
 * @returns {Promise<void>}
 * @throws {ProtocolWriteError} If the event cannot be persisted (code: 'EVENT_PERSISTENCE_FAILED', status: 500)
 */
async function appendProtocolEvent(event: ProtocolEvent, of: EventOf): Promise<void> {
  const events = getServiceClient().from('protocol_events');
  const { error } = of === 'an answer'
    ? await events.upsert(event, { onConflict: 'idempotency_key', ignoreDuplicates: true })
    : await events.insert(event);
  if (!error) return;

  const { command_type, aggregate_type, aggregate_id } = event;
  logger.error('[protocolWrite] Event not recorded', {
    command_type, aggregate_type, aggregate_id, code: error.code, message: error.message,
  });
  const where = LOOK_UP[aggregate_type] ? `GET ${LOOK_UP[aggregate_type]}${aggregate_id}` : `${aggregate_type} ${aggregate_id}`;
  const outcome = {
    'an answer': 'The check was not answered.',
    'a change to come': 'Nothing was changed.',
    'a change that was made': `The change may have been made. Look it up before you try again: ${where}`,
  }[of];
  throw new ProtocolWriteError(
    `EVENT_WRITE_REQUIRED: The event of ${command_type} for ${aggregate_type}/${aggregate_id} could not be recorded. ${outcome}`,
    { code: 'EVENT_PERSISTENCE_FAILED', status: 500, cause: error },
  );
}

// ── The Protocol Write Function ─────────────────────────────────────────────

/**
 * THE PROTOCOL WRITE — Single choke point for all trust-changing state transitions.
 *
 * Every trust-changing write in EMILIA should flow through this function.
 * It enforces a strict pipeline:
 *
 *   1. Validate command (type-specific schema validation)
 *   2. Assert invariants (protocol-level invariants that must hold)
 *   3. Resolve authority (who is the actor, what can they do)
 *   4. Detect abuse (disputes and reports)
 *   5. Ensure idempotency (check idempotency key)
 *   6. Execute the handler (evaluates, and updates the current-state tables)
 *   7. Build protocol event (append-only event record)
 *   8. Append event to protocol_events table
 *   9. Cache the result for an identical retry
 *  10. Emit telemetry
 *  11. Return projection
 *
 * Some handlers do steps 7 and 8 themselves: issue_commit before it stores the
 * commit, and handshakes in one database transaction with the change.
 *
 * @param {object} command
 * @param {string} command.type - One of COMMAND_TYPES
 * @param {object} command.input - Type-specific input data
 * @param {object|string} command.actor - The acting entity (object from auth middleware or string ID)
 * @param {object} [command.requestMeta] - Request metadata (role, source, ip, etc.)
 * @returns {Promise<object>} The result projection from the underlying canonical function
 * @throws {ProtocolWriteError} On validation failure, invariant violation, or unknown command
 */
export async function protocolWrite(command: ProtocolCommand): Promise<any> {
  const startTime = Date.now();

  // ── Step 1: Assert protocol invariants ──
  assertInvariants(command);

  // ── Step 2: Validate command (type-specific) ──
  const validator = VALIDATORS[command.type];
  if (validator) {
    validator(command);
  }
  // The event of a write holds its input, so an input that cannot be recorded
  // is refused before anything changes.
  if (!CHECKS.has(command.type)) canonicalCommand(command);

  // ── Step 3: Resolve authority ──
  const authority = resolveAuthority(command);

  // ── Step 4: Abuse / authorization checks ──
  // For dispute and report commands, run abuse detection
  if (command.type === COMMAND_TYPES.FILE_DISPUTE || command.type === COMMAND_TYPES.FILE_REPORT) {
    try {
      const supabase = getServiceClient();
      const abuseType = command.type === COMMAND_TYPES.FILE_DISPUTE ? 'dispute' : 'report';
      const abuseParams = command.type === COMMAND_TYPES.FILE_DISPUTE
        ? { filer_entity_id: authority.id, receipt_id: command.input.receipt_id }
        : { entity_id: command.input.entity_id, report_type: command.input.report_type, reporter_ip_hash: command.input.reporter_ip_hash };

      const abuseCheck = await checkAbuse(supabase, abuseType, abuseParams, { failClosed: true });
      if (!abuseCheck.allowed) {
        throw new ProtocolWriteError(
        `Action blocked by abuse detection: ${abuseCheck.pattern}`,
        { code: 'ABUSE_DETECTED', status: 429 },
      );
      }
      if (abuseCheck.pattern) {
        logger.warn('[protocolWrite] Accepted, for operator review', {
          pattern: abuseCheck.pattern,
          action: abuseCheck.action,
          command_type: command.type,
          actor: authority.id,
          entity_id: command.input.entity_id,
          receipt_id: command.input.receipt_id,
        });
      }
    } catch (e) {
      // If it's our own ProtocolWriteError, rethrow
      if (e instanceof ProtocolWriteError) throw e;
      logger.error('[protocolWrite] Abuse check unavailable; refusing write:', e.message);
      throw new ProtocolWriteError(
        'Abuse-control state is unavailable; retry later',
        { code: 'ABUSE_CHECK_UNAVAILABLE', status: 503 },
      );
    }
  }

  // ── Step 5: Ensure idempotency ──
  const commandKey = IDEMPOTENT_COMMANDS.has(command.type) ? computeIdempotencyKey(command) : null;
  if (commandKey) {
    const cachedResult = checkIdempotencyCache(commandKey);
    if (cachedResult !== null) {
      return { ...cachedResult, _idempotent: true };
    }
  }

  // ── Step 6: Execute handler (delegates to canonical function) ──
  const handler = HANDLERS[command.type];
  if (!handler) {
    // This should never happen given invariant check, but defense in depth
    /* c8 ignore next */
    throw new ProtocolWriteError(`No handler for command type: ${command.type}`, { code: 'NO_HANDLER', status: 500 });
  }

  let protocolEvent = null as ProtocolEvent | null;
  let handled = false;
  const recordEvent = async (eventAggregateId: string, answer?: Record<string, unknown>) => {
    const event = buildProtocolEvent({
      aggregateType: COMMAND_TO_AGGREGATE[command.type],
      aggregateId: eventAggregateId,
      commandType: command.type,
      payload: answer ?? (command.input || {}),
      actorAuthorityId: authority.id,
      // idempotency_key is UNIQUE in protocol_events, and an identical write can
      // run again. So every run records its event under its own key.
      idempotencyKey: answer
        ? answerKey(command.type, authority.id, eventAggregateId, answer)
        : crypto.randomUUID(),
      parentEventHash: null,
    });
    await appendProtocolEvent(event, answer ? 'an answer' : handled ? 'a change that was made' : 'a change to come');
    protocolEvent = event;
  };

  const handlerResult = await handler(command, recordEvent);
  handled = true;
  const { result, aggregateId, _answer, _protocolEventWritten, _skipProtocolEvent } = handlerResult;

  // If the canonical function returned an error (not thrown), propagate it
  if (result && result.error) {
    return result;
  }

  // ── Step 7-8: Build and append protocol event ──
  // Skip if the handler already recorded the event, before the state change or
  // atomically with it (e.g., via RPC).
  if (!protocolEvent && !_protocolEventWritten && !_skipProtocolEvent) {
    await recordEvent(aggregateId, _answer);
  }

  // ── Step 9: Cache for idempotency ──
  if (commandKey) setIdempotencyCache(commandKey, result);

  // ── Step 10: Emit telemetry ──
  const durationMs = Date.now() - startTime;
  if (protocolEvent) {
    emitTelemetry(protocolEvent, command, durationMs);
  }

  // ── Step 11: Return projection ──
  return result;
}

// ── Exports for testing ─────────────────────────────────────────────────────

export const _internals = {
  computeIdempotencyKey,
  buildProtocolEvent,
  sha256,
  assertInvariants,
  resolveAuthority,
  VALIDATORS,
  HANDLERS,
  VALID_COMMAND_TYPES,
  COMMAND_TO_AGGREGATE,
  IDEMPOTENT_COMMANDS,
  _idempotencyCache,
};
