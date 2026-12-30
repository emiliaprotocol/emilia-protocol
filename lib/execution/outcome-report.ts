// SPDX-License-Identifier: Apache-2.0
// What is reported to have run after an approval was used.
//
// An executor that holds the complete canonical action reports it as
// executed_action, and the hash is compared with the approved one. An agent has
// only the values of the call it made. It states those as observed_action, and
// each is compared with the approved value. A value that is left out is "not
// stated". It is never taken from the approval: a report that only repeats the
// approval proves nothing.
//
// When nothing ran, or nobody knows, there are no values. That is reported as an outcome
// of its own. An approval stays used up whatever is reported: a new attempt needs a new
// approval.
//
// Either way it is the statement of whoever reports, who may be the executor or an
// agent that watched it. Nothing here shows that the action happened, or what it did.

import crypto from 'node:crypto';
import { actionMaterialFields, verifyExecutionBindingContract } from './binding-contract.js';

/**
 * Bound into the approval, but about the request: who asked, under which policy, and
 * how the request itself describes the change. An executor does not observe these. It
 * may state them, and then they are compared.
 */
const ABOUT_THE_REQUEST = new Set([
  'organization_id', 'actor_id', 'action_type', 'policy_id', 'policy_hash',
  'risk_flags', 'display_summary', 'target_changed_fields',
]);

/** A state is approved by its hash, and may be stated in full. */
const STATED_AS: Record<string, string> = { before_state: 'before_state_hash', after_state: 'after_state_hash' };

const stated = (value: unknown) => value !== undefined && value !== null;
const own = (values: any, field: string) => (Object.hasOwn(values ?? {}, field) ? values[field] : undefined);
const kind = (value: unknown) => (Array.isArray(value) ? 'list' : typeof value);

/** What can be on file for a used approval, and the audit event that says it. */
export const REPORT_EVENTS = Object.freeze({
  /** It ran, and no stated value differs from the approval. */
  executed: 'guard.trust_receipt.executed',
  /** Something else ran than was approved. */
  execution_drift: 'guard.trust_receipt.execution_drift',
  /** The reporter knows that nothing ran. */
  not_executed: 'guard.trust_receipt.not_executed',
  /** It may have run. */
  indeterminate: 'guard.trust_receipt.indeterminate',
});
export type ReportedOutcome = keyof typeof REPORT_EVENTS;

/** The report on file, or undefined. A receipt takes one. */
export const findReport = <E extends { event_type: string }>(events: E[]): E | undefined => (
  events.find(({ event_type }) => Object.values<string>(REPORT_EVENTS).includes(event_type)));

/** How a reporter can know that nothing ran. An error or a timeout is no such way. */
const KNOWN_NOT_TO_RUN = ['stopped_before_start', 'refused_by_provider'];

/** Why a report that nothing ran, or that nobody knows, cannot be taken. Null when it can. */
export function outcomeProblem(report: Record<string, unknown>): string | null {
  const { outcome, reason, execution_id } = report;
  if (outcome !== 'not_executed' && outcome !== 'indeterminate') {
    return 'outcome must be not_executed or indeterminate. To report what ran, leave it out and send what ran.';
  }
  if (report.executed_action !== undefined || report.observed_action !== undefined) {
    return `A report that says ${outcome} has no executed_action or observed_action.`;
  }
  if (outcome === 'indeterminate') {
    return reason === undefined || (typeof reason === 'string' && /^[\w.:-]{1,64}$/.test(reason)) ? null
      : 'reason must be the kind of error, for example TimeoutError, and not its message.';
  }
  if (!KNOWN_NOT_TO_RUN.includes(reason as string)) {
    return `reason must say how it is known that nothing ran: ${KNOWN_NOT_TO_RUN.join(' or ')}. If it is not known, the outcome is indeterminate.`;
  }
  return reason === 'refused_by_provider' && !(typeof execution_id === 'string' && execution_id)
    ? 'execution_id must hold what the provider called its refusal, for example an error ID or code.'
    : null;
}

export interface StatedComparison {
  /** Stated, and the same as approved. */
  as_approved: string[];
  /** Stated, and not what was approved, or nothing the approval names. */
  different: string[];
  /** Approved, and left out of the statement. */
  not_stated: string[];
}

/** Compare the values a report states with the approved ones. */
export function compareStatedValues(contract: any, values: Record<string, unknown>): StatedComparison {
  const { mismatched_fields, missing_fields } = verifyExecutionBindingContract({
    contract: { ...contract, required: true },
    observedAction: values,
  });
  const approved = new Set<string>(contract?.required_fields ?? []);
  const fields = [...new Set(Object.keys(values).filter((field) => stated(values[field])).map((field) => STATED_AS[field] ?? field))];
  const different = fields.filter((field) => !approved.has(field) || mismatched_fields.includes(field));
  return {
    as_approved: fields.filter((field) => !different.includes(field)),
    different,
    not_stated: missing_fields.filter((field: string) => !ABOUT_THE_REQUEST.has(field)),
  };
}

/**
 * Why a statement cannot be compared at all, or null. Such a statement is refused
 * before anything is recorded: a receipt takes one report, and a slip in its form
 * must not become a recorded difference.
 */
export function statementProblem(contract: any, values: Record<string, unknown>): string | null {
  if (!contract?.field_values || !contract.action_type) {
    return 'This receipt keeps no approved values to compare with. Send the complete executed_action.';
  }
  const known = new Set([...actionMaterialFields(contract.action_type), ...Object.keys(STATED_AS)]);
  const fields = Object.keys(values).filter((field) => stated(values[field]));
  if (fields.length === 0) return 'observed_action states no value.';
  const unknown = fields.filter((field) => !known.has(field));
  if (unknown.length > 0) {
    return `observed_action has members that ${contract.action_type} does not know: ${unknown.join(', ').slice(0, 200)}`;
  }
  const empty = fields.find((field) => values[field] === '');
  if (empty) return `${empty} is empty. Leave out what is not known.`;
  // An approval cannot have it in another form either (lib/guard-action-inputs.ts).
  if (stated(values.currency) && !/^[A-Z]{3}$/.test(String(values.currency))) {
    return 'currency must be a three-letter uppercase code.';
  }
  const other = fields.find((field) => {
    const approved = own(contract.field_values, field);
    return stated(approved) && kind(values[field]) !== kind(approved);
  });
  return other ? `${other} must be a ${kind(own(contract.field_values, other))}, as in the approved action.` : null;
}

/**
 * The id of the one report a receipt takes. It is derived from the receipt, so that
 * the primary key of the audit log refuses another one, also when two arrive at once.
 */
export function reportEventId(receiptId: string): string {
  const hex = crypto.createHash('sha256').update(`guard.trust_receipt.report:${receiptId}`).digest('hex');
  // A UUID of version 8, whose content is up to the application (RFC 9562).
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-8${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

/** The values an approval is about, for a reader who may see them. */
export function approvedValues(contract: any): Record<string, unknown> | null {
  if (!contract?.field_values) return null;
  return Object.fromEntries(Object.entries(contract.field_values)
    .filter(([field]) => field === 'action_type' || !ABOUT_THE_REQUEST.has(field)));
}

/** The report on file for a receipt, or null while nobody has reported. */
export function describeOutcomeReport(events: any[], contract: any) {
  const report = findReport(events);
  if (!report) return null;
  const said = report.after_state ?? {};
  const check = said.execution_binding_check ?? {};
  const values = said.stated_values ?? check.observed_values;
  return {
    // One of REPORT_EVENTS.
    status: said.receipt_status ?? null,
    // Why nothing ran, or what kind of error left it open. Null for a report of what ran.
    reason: said.reason ?? null,
    // The service compared the statement with the approval and checked nothing else.
    basis: 'reporter_statement',
    reported_by: report.actor_id ?? null,
    reported_at: report.created_at ?? null,
    executing_system: said.executing_system ?? null,
    execution_id: said.execution_id ?? null,
    executed_at: said.executed_at ?? null,
    binding_status: said.binding_status ?? null,
    // Null in reports from before the service kept which values were stated.
    as_approved: said.as_approved ?? null,
    not_stated: said.not_stated ?? null,
    different: (said.different ?? check.mismatched_fields ?? []).map((field: string) => ({
      field,
      approved: own(contract?.field_values, field) ?? null,
      stated: own(values, field) ?? null,
    })),
  };
}
