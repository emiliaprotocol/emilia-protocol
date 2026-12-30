import { canonicalize, hashCanonical } from './execution-binding.js';
/** What a comparison found. Without anything to compare, only the first five members are there. */
export interface ExecutionBinding {
    ok: boolean;
    required: boolean;
    required_fields: any[];
    signed_hash: string | null;
    observed_hash: string | null;
    '@version'?: string;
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
export declare function materialFieldsFor(requirement: any): any[];
/** Why an observed action has no digest: name the members that are not plain data. */
export declare function unreadableObservation(observedAction: unknown): string;
/** Where an observed action differs from the whole action that was signed, field by field. */
export declare function wholeActionDifference(receipt: any, observedAction: unknown): string;
/**
 * Verifies that the signed claim and the executor-observed mutation fields
 * match. The executor must pass `observedAction` from the system of record, not
 * from the agent request body.
 *
 * A manifest entry lists the fields to compare (`execution_binding.required_fields`).
 *
 * `detail` says in words which field is missing or different.
 */
export declare function verifyExecutionBinding({ requirement, receipt, observedAction }?: {
    requirement?: any;
    receipt?: any;
    observedAction?: any;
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