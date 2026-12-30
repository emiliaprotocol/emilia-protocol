// SPDX-License-Identifier: Apache-2.0
/**
 * lib/wysiwys/payment-lines — who is paid and where the money goes, as
 * labelled lines for the approval page.
 *
 * These lines stand BESIDE the signed rendering, not inside it. Adding them to
 * EP-WYSIWYS-RENDER-v1 would change display_hash for every payment, so an
 * approval requested or signed before the change could no longer be re-derived.
 * Leaving the profile alone loses nothing: the values come from the same
 * canonical action, and action_hash, which display_hash contains, covers them.
 */
import { actionMaterialFields } from '../execution/binding-contract.js';
import { visibleText } from './neutralize.js';

export interface PaymentLine {
  label: string;
  value: string;
}

/** Three names for the same party; input validation refuses different ones. */
const PAYEE_FIELDS = Object.freeze(['counterparty_name', 'payee_name', 'beneficiary_name']);
const PAYEE_COUNTRY_FIELDS = Object.freeze(['counterparty_country', 'beneficiary_country']);
const DESTINATION_FIELDS: ReadonlyArray<readonly [string, string]> = Object.freeze([
  ['bank_account', 'Destination account'],
  ['iban', 'Destination IBAN'],
  ['routing_number', 'Destination routing number'],
  ['swift_bic', 'Destination BIC'],
  ['payment_address', 'Destination address'],
  ['payment_destination_hash', 'Destination fingerprint'],
  ['destination_hash', 'Destination record fingerprint'],
  ['bank_account_hash', 'Destination account fingerprint'],
  ['routing_number_hash', 'Destination routing fingerprint'],
] as const);

export const NOT_STATED = 'not stated in this request';

function stated(action: Record<string, unknown>, field: string): string | null {
  if (!Object.prototype.hasOwnProperty.call(action, field)) return null;
  const value = action[field];
  if (value === null || value === undefined || value === '') return null;
  return visibleText(typeof value === 'string' ? value : JSON.stringify(value));
}

/** Every distinct value the fields carry, so that none can hide behind another. */
function statedValues(action: Record<string, unknown>, fields: readonly string[]): string | null {
  const values = fields.map((field) => stated(action, field)).filter((value) => value !== null);
  return values.length ? [...new Set(values)].join(' · ') : null;
}

/**
 * The payee and destination of a signed action. An action type that pays money
 * or changes where it goes always gets both lines: a request that leaves one
 * out says so, instead of leaving the approver to notice a missing line.
 */
export function paymentLines(action: Record<string, unknown>): PaymentLine[] {
  const pays = actionMaterialFields(String(action.action_type ?? '')).includes('payee_name');
  const payee = statedValues(action, PAYEE_FIELDS);
  const country = statedValues(action, PAYEE_COUNTRY_FIELDS);
  const destinations = DESTINATION_FIELDS
    .map(([field, label]) => ({ label, value: stated(action, field) }))
    .filter((line): line is PaymentLine => line.value !== null);
  return [
    ...(payee !== null || pays ? [{ label: 'Payee', value: payee ?? NOT_STATED }] : []),
    ...(country !== null ? [{ label: 'Payee country', value: country }] : []),
    ...(destinations.length || !pays ? destinations : [{ label: 'Destination', value: NOT_STATED }]),
  ];
}
