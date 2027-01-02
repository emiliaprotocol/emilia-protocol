import { canonicalize, hashCanonical } from './execution-binding.js';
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
 * The digest of what an observation says in the fields compared beside a list, so that a later
 * look at the record notices a change there too. Null when one is missing or is no plain data.
 */
export declare function besideListDigest(observedAction: unknown, fields: readonly PropertyKey[]): string | null;
export declare function materialFieldsFor(requirement: any): any[];
/** Why an observed action has no digest: name the members that are not plain data. */
export declare function unreadableObservation(observedAction: unknown): string;
/** Why an observed action cannot be copied, or null when it can be: name the members that are more than data. */
export declare function uncopyableObservation(observedAction: unknown): string | null;
/** Where an observed action differs from the whole action that was signed, field by field. */
export declare function wholeActionDifference(receipt: any, observedAction: unknown): string;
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
export declare function verifyExecutionBinding(input?: {
    requirement?: any;
    receipt?: any;
    observedAction?: any;
    requireSignedFields?: boolean;
}): ExecutionBinding;
declare const _default: {
    EXECUTION_BINDING_VERSION: string;
    canonicalize: typeof canonicalize;
    hashCanonical: typeof hashCanonical;
    materialFieldsFor: typeof materialFieldsFor;
    verifyExecutionBinding: typeof verifyExecutionBinding;
};
export default _default;
//# sourceMappingURL=observed-action.d.ts.map