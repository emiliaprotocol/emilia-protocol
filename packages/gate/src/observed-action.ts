// SPDX-License-Identifier: Apache-2.0
// Execution-field binding for EMILIA Gate. This is the executor-side control
// that prevents "the signed claim said X, the system mutated Y".

import { approvalActionHash } from '@emilia-protocol/require-receipt';
import {
  assertCanonicalJson, canonicalize, EXECUTION_BINDING_VERSION, hashCanonical, isPlainObject,
} from './execution-binding.js';

/**
 * How many members an observation may have when it is itself the list of what is compared.
 * The hosted form of an action has at most 64. Without a limit, whoever names the members
 * of a call decides how long the comparison takes.
 */
const MAX_OBSERVED_MEMBERS = 256;

/**
 * Claim members that say something about the approval or its evaluation and not about the
 * action: those of `@emilia-protocol/require-receipt`, and those of the hosted receipt's
 * claim. Outside a manifest's list, and unless the signed action has them too, a column of the
 * same name in a record is not held against them.
 */
const APPROVAL_ENVELOPE_FIELDS: ReadonlySet<PropertyKey> = new Set([
  'outcome', 'approver', 'approver_key_id', 'approver_public_key', 'signoff', 'quorum',
  'observed_decision', 'enforcement_mode', 'policy_id', 'policy_hash', 'action_hash',
  'before_state_hash', 'after_state_hash',
]);

type FieldRead =
  | { state: 'missing' }
  | { state: 'invalid' }
  | { state: 'conflict' }
  | { state: 'valid'; value: any };

/** What a comparison found. Without anything to compare, only the first five members are there. */
export interface ExecutionBinding {
  ok: boolean;
  required: boolean;
  required_fields: any[];
  signed_hash: string | null;
  observed_hash: string | null;
  /** Fields outside a manifest's list that the receipt and the observation both state. */
  beside_list_fields?: PropertyKey[];
  /** The digest of what the observation says in those fields; null when one is no plain data. */
  beside_list_hash?: string | null;
  '@version'?: string;
  /**
   * Present when every field of the observation was compared: `observed_action` where no manifest
   * listed any, `list_and_observed_action` where the listed ones were compared as well.
   */
  field_source?: 'observed_action' | 'list_and_observed_action';
  missing_signed_fields?: PropertyKey[];
  missing_observed_fields?: PropertyKey[];
  invalid_signed_fields?: PropertyKey[];
  invalid_observed_fields?: PropertyKey[];
  /** Signed twice, in the claim and in `claim.canonical_action`, with different values. */
  conflicting_signed_fields?: PropertyKey[];
  mismatched_fields?: PropertyKey[];
  /** Only with `ok: false`: which field is missing or different, in words. */
  detail?: string;
  note?: string;
}

/**
 * One own data member of a plain object. `null` is a value here. A getter, a hidden
 * member or one that a prototype supplies is never read.
 */
function ownField(container: unknown, field: PropertyKey): FieldRead {
  if (!isPlainObject(container)) return { state: 'invalid' };
  const descriptor = Object.getOwnPropertyDescriptor(container, field);
  if (!descriptor) return { state: 'missing' };
  if (descriptor.enumerable !== true || !Object.hasOwn(descriptor, 'value')) return { state: 'invalid' };
  try {
    assertCanonicalJson(descriptor.value);
    return { state: 'valid', value: descriptor.value };
  } catch {
    return { state: 'invalid' };
  }
}

function ownText(container: unknown, field: string): string | null {
  const read = ownField(container, field);
  return read.state === 'valid' && typeof read.value === 'string' ? read.value : null;
}

/** A field that a manifest lists has to say something: `null` counts as missing there. */
function listedField(field: FieldRead): FieldRead {
  return field.state === 'valid' && field.value === null ? { state: 'missing' } : field;
}

function equalValue(a, b) {
  return canonicalize(a) === canonicalize(b);
}

/**
 * Why the facts in `claim.canonical_action` do not count, or null when they do.
 *
 * `@emilia-protocol/require-receipt` reads its `requiredFields` by the same rule, and this
 * uses its digest function: `claim.action_hash` must be the digest of exactly this object.
 * The claim must also name the same action type, so the facts of one action never stand in
 * for those of another.
 */
function canonicalActionRefusal(claim: unknown, action: unknown): string | null {
  if (!isPlainObject(action)) return 'it is not an object';
  let digest: string;
  try { digest = approvalActionHash(action); } catch { return 'it has no digest in the form issuers use'; }
  const claimed = ownText(claim, 'action_hash') ?? '';
  if (`sha256:${claimed.replace(/^sha256:/, '').toLowerCase()}` !== digest) return 'claim.action_hash is not its digest';
  const type = ownText(claim, 'action_type');
  return type && ownText(action, 'action_type') === type ? null : 'claim.action_type names another action type';
}

/**
 * Read the signed fields of a claim by one rule.
 *
 * An issuer may write the facts of an action into the claim itself, or sign the action as
 * one object, `claim.canonical_action`, as the EMILIA hosted service does. A field is read
 * from the claim. A field that the claim does not have is read from the canonical action,
 * but only when that object is bound to the claim. Where both have the field they must
 * agree, bound or not: with two values nobody can say which one was approved. Only a
 * direct member counts, never one further inside.
 */
function signedFields(claim: unknown) {
  const held = ownField(claim, 'canonical_action');
  const action = held.state === 'valid' ? held.value : null;
  const refusal = held.state === 'valid' ? canonicalActionRefusal(claim, action) : null;
  /** What the receipt says about a field, also in a canonical action that does not count. */
  const stated = (field: PropertyKey): FieldRead => {
    const direct = ownField(claim, field);
    if (direct.state === 'invalid' || held.state === 'invalid') return { state: 'invalid' };
    const inAction: FieldRead = isPlainObject(action) ? ownField(action, field) : { state: 'missing' };
    if (direct.state !== 'valid') return inAction;
    return inAction.state === 'missing'
      || (inAction.state === 'valid' && equalValue(inAction.value, direct.value)) ? direct : { state: 'conflict' };
  };
  return {
    refusal,
    stated,
    read: (field: PropertyKey): FieldRead => (
      refusal !== null && ownField(claim, field).state === 'missing' ? { state: 'missing' } : stated(field)),
    /** Every fact that the receipt says something about: not what it says about the approval. */
    facts: () => new Set([
      ...(isPlainObject(claim) ? Reflect.ownKeys(claim as object).filter((key) => !APPROVAL_ENVELOPE_FIELDS.has(key)) : []),
      ...(isPlainObject(action) ? Reflect.ownKeys(action as object) : []),
    ]),
  };
}

/**
 * The digest of what an observation says in the fields compared beside a list, so that a later
 * look at the record notices a change there too. Null when one is missing or is no plain data.
 */
export function besideListDigest(observedAction: unknown, fields: readonly PropertyKey[]): string | null {
  const values = Object.create(null);
  for (const field of fields) {
    const read = ownField(observedAction, field);
    if (read.state !== 'valid') return null;
    values[field] = JSON.parse(canonicalize(read.value)); // a record may hold one object twice
  }
  return hashCanonical(values);
}

export function materialFieldsFor(requirement) {
  const fields = requirement?.execution_binding?.required_fields;
  return Array.isArray(fields) ? [...new Set(fields.filter(Boolean))] : [];
}

/** Name fields for a reader: quoted, on one line, and a dozen at most. */
function named(fields: readonly PropertyKey[]): string {
  const shown = fields.slice(0, 12).map((field) => (typeof field === 'string' ? JSON.stringify(field) : String(field)));
  return `${shown.join(', ')}${fields.length > shown.length ? ` and ${fields.length - shown.length} more` : ''}`;
}

/** One part of a refusal in words, or null when no field is concerned. */
function listing(label: string, fields: readonly PropertyKey[]): string | null {
  return fields.length > 0 ? `${label}: ${named(fields)}` : null;
}

/** A name that is text. A symbol is not, and half a character is not: no record could hold it. */
function isText(name: PropertyKey): boolean {
  return typeof name === 'string' && !/\p{Surrogate}/u.test(name);
}

/** Why nothing can be compared with an observation, or null when its fields can be. */
function observationRefusal(observedAction: unknown): string | null {
  const problem = observedAction === undefined || observedAction === null ? 'has no value'
    : !isPlainObject(observedAction) ? 'is not a plain object'
      : Reflect.ownKeys(observedAction).length === 0 ? 'is empty'
        : Reflect.ownKeys(observedAction).length > MAX_OBSERVED_MEMBERS ? `has more than ${MAX_OBSERVED_MEMBERS} members`
          : Reflect.ownKeys(observedAction).some((field) => !isText(field)) ? 'has a member that is not named by text' : null;
  return problem && `observedAction ${problem}, so nothing can be compared`;
}

/** Why an observed action has no digest: name the members that are not plain data. */
export function unreadableObservation(observedAction: unknown): string {
  const refusal = observationRefusal(observedAction);
  if (refusal !== null) return refusal;
  const fields = Reflect.ownKeys(observedAction as object).filter((field) => ownField(observedAction, field).state !== 'valid');
  return listing('not plain JSON data in observedAction (numbers must be whole)', fields) ?? 'observedAction as a whole is not plain JSON data';
}

/** Why an observed action cannot be copied, or null when it can be: name the members that are more than data. */
export function uncopyableObservation(observedAction: unknown): string | null {
  const copies = (value: unknown) => {
    try { structuredClone(value); return true; } catch { return false; }
  };
  if (copies(observedAction)) return null;
  const fields = isPlainObject(observedAction)
    ? Object.keys(observedAction as object).filter((field) => !copies((observedAction as Record<string, unknown>)[field])) : [];
  return listing('not data in observedAction, so it cannot be copied', fields) ?? 'observedAction as a whole cannot be copied';
}

/** Where an observed action differs from the whole action that was signed, field by field. */
export function wholeActionDifference(receipt: any, observedAction: unknown): string {
  const signedAction: unknown = receipt?.payload?.claim?.canonical_action;
  const fields = [...new Set([signedAction, observedAction].flatMap((action) => (isPlainObject(action) ? Reflect.ownKeys(action as object) : [])))];
  const lacking = (action: unknown) => fields.filter((field) => ownField(action, field).state === 'missing');
  const different = fields.filter((field) => {
    const signed = ownField(signedAction, field);
    const observed = ownField(observedAction, field);
    return signed.state === 'valid' && observed.state === 'valid' && !equalValue(signed.value, observed.value);
  });
  return [
    'observedAction must be the whole action that was approved',
    listing('not given by observedAction', lacking(observedAction)),
    listing('not signed by the receipt', lacking(signedAction)),
    listing('different in observedAction and in the receipt', different),
  ].filter((part) => part !== null).join('; ');
}

/**
 * Verifies that the signed claim and the executor-observed mutation fields
 * match. The executor must pass `observedAction` from the system of record, not
 * from the agent request body.
 *
 * A manifest entry lists the fields to compare (`execution_binding.required_fields`).
 * A field outside the list is not required. But where the receipt says something about it
 * and `observedAction` does too, both have to say the same.
 *
 * Without such a list, every field of `observedAction` is compared: an observation that
 * was passed is never ignored. Only without a list and without `observedAction` is there
 * nothing to compare (`required: false`). `observedAction: undefined` counts as passed,
 * so a lookup that finds nothing does not switch the comparison off.
 *
 * A list names the facts that matter in a record of your own. It cannot vouch for a field that
 * somebody else added. `requireSignedFields` compares every field of `observedAction` beside the
 * list too, so one that the receipt does not sign is refused. It is for an observation that is
 * itself handed to the action, such as the arguments of a tool: there every member counts.
 * Whoever asks for it and gives no observation is refused, with a list or without one.
 *
 * `detail` says in words which field is missing or different.
 */
export function verifyExecutionBinding(input: {
  requirement?: any;
  receipt?: any;
  observedAction?: any;
  requireSignedFields?: boolean;
} = {}): ExecutionBinding {
  const { requirement, receipt, observedAction } = input;
  const requireSignedFields = Boolean(input.requireSignedFields);
  const listed = materialFieldsFor(requirement);
  const byList = listed.length > 0;
  if (!byList && !requireSignedFields && !('observedAction' in input)) {
    return { ok: true, required: false, required_fields: [], signed_hash: null, observed_hash: null };
  }
  const everyField = !byList || requireSignedFields;
  const refusal = everyField ? observationRefusal(observedAction) : null;
  const requiredFields: any[] = [...listed];

  const signed = signedFields(receipt?.payload?.claim || {});
  const observed = observedAction || {};
  const missingSigned: PropertyKey[] = [];
  const missingObserved: PropertyKey[] = [];
  const invalidSigned: PropertyKey[] = [];
  const invalidObserved: PropertyKey[] = [];
  const conflictingSigned: PropertyKey[] = [];
  const mismatched: PropertyKey[] = [];
  // Null-prototype accumulators. A required field literally named `__proto__`
  // written onto a plain `{}` hits Object.prototype's setter instead of
  // creating an own key: the value silently escapes the binding digest, and
  // when it is an object it repoints the accumulator's prototype so the
  // aggregate re-check below throws with nothing to attribute the refusal to.
  const signedValues = Object.create(null);
  const observedValues = Object.create(null);
  // Field names accepted into each accumulator, recorded at the point of
  // acceptance. The aggregate re-check refuses by this list rather than reading
  // the accumulator back, so a refusal stays attributable for every property
  // key -- including names no `Object.keys` walk can return.
  const signedAccepted: PropertyKey[] = [];
  const observedAccepted: PropertyKey[] = [];
  const required = new Set<PropertyKey>();

  /** Compare one field. What a list names has to say something; elsewhere `null` is a value. */
  const compare = (key: PropertyKey, read: (field: FieldRead) => FieldRead) => {
    required.add(key);
    const expected = read(signed.read(key));
    const actual = read(ownField(observed, key));
    if (expected.state === 'missing') {
      missingSigned.push(key);
    } else if (expected.state === 'conflict') {
      conflictingSigned.push(key);
    } else if (expected.state === 'invalid') {
      invalidSigned.push(key);
    } else {
      signedValues[key] = expected.value;
      signedAccepted.push(key);
    }
    if (actual.state === 'missing') {
      missingObserved.push(key);
    } else if (actual.state !== 'valid') {
      invalidObserved.push(key);
    } else {
      observedValues[key] = actual.value;
      observedAccepted.push(key);
    }
    if (expected.state === 'valid' && actual.state === 'valid'
        && !equalValue(expected.value, actual.value)) mismatched.push(key);
  };

  for (const field of listed) {
    // Resolve the property key exactly once per iteration. A non-string entry
    // is coerced on every use, so reading through the raw entry and writing
    // through it again can address two different properties.
    compare(typeof field === 'symbol' ? field : String(field), listedField);
  }
  // Every other field of the observation, where it counts as a whole. The refusal above has
  // limited their number.
  for (const key of everyField && refusal === null ? Reflect.ownKeys(observedAction) : []) {
    if (required.has(key)) continue;
    requiredFields.push(key);
    compare(key, (field) => field);
  }

  // Beside the list: what the receipt and the executor both state has to agree. The names
  // come from the receipt, so their number does not depend on the caller.
  const beside: PropertyKey[] = [];
  for (const key of byList && isPlainObject(observed) ? signed.facts() : []) {
    const actual = ownField(observed, key);
    if (required.has(key) || actual.state === 'missing') continue;
    beside.push(key);
    const expected = signed.stated(key);
    if (expected.state === 'conflict') conflictingSigned.push(key);
    else if (expected.state !== 'valid') invalidSigned.push(key);
    else if (actual.state !== 'valid') invalidObserved.push(key);
    else if (!equalValue(expected.value, actual.value)) mismatched.push(key);
  }

  // Per-field checks do not see one object reused by two required fields.
  // Validate the aggregate graphs before computing either digest.
  try { assertCanonicalJson(signedValues); } catch {
    for (const field of signedAccepted) {
      if (!invalidSigned.includes(field)) invalidSigned.push(field);
    }
  }
  try { assertCanonicalJson(observedValues); } catch {
    for (const field of observedAccepted) {
      if (!invalidObserved.includes(field)) invalidObserved.push(field);
    }
  }

  const problems = [
    refusal,
    listing(signed.refusal === null ? 'not signed by the receipt'
      : `not signed by the receipt (claim.canonical_action does not count: ${signed.refusal})`, missingSigned),
    listing('signed twice with different values, in claim and in claim.canonical_action', conflictingSigned),
    listing('not plain JSON data in the receipt', invalidSigned),
    listing('not given by observedAction', missingObserved),
    listing(isPlainObject(observed) ? 'not plain JSON data in observedAction (numbers must be whole)'
      : 'not given, because observedAction is not a plain object', invalidObserved),
    listing('different in observedAction and in the receipt', mismatched),
  ].filter((problem) => problem !== null);

  return {
    '@version': EXECUTION_BINDING_VERSION,
    ok: problems.length === 0,
    required: true,
    required_fields: requiredFields,
    ...(beside.length > 0 ? { beside_list_fields: beside, beside_list_hash: besideListDigest(observed, beside) } : {}),
    ...(everyField ? { field_source: byList ? 'list_and_observed_action' as const : 'observed_action' as const } : {}),
    missing_signed_fields: missingSigned,
    missing_observed_fields: missingObserved,
    invalid_signed_fields: invalidSigned,
    invalid_observed_fields: invalidObserved,
    ...(conflictingSigned.length > 0 ? { conflicting_signed_fields: conflictingSigned } : {}),
    mismatched_fields: mismatched,
    signed_hash: refusal === null && invalidSigned.length === 0 && conflictingSigned.length === 0
      ? hashCanonical(signedValues) : null,
    observed_hash: refusal === null && invalidObserved.length === 0 ? hashCanonical(observedValues) : null,
    ...(problems.length > 0 ? { detail: problems.join('; ') } : {}),
    note: 'Executor MUST provide observedAction from the system of record; request-body fields are not a trust source.',
  };
}

export default {
  EXECUTION_BINDING_VERSION,
  canonicalize,
  hashCanonical,
  materialFieldsFor,
  verifyExecutionBinding,
};
