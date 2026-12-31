type JsonObject = Record<string, any>;
type FetchLike = typeof fetch;
type RequesterAuthorization = string | (() => string | Promise<string>);
export declare const EP_APPROVAL_FLOW = "EP-APPROVAL-v1";
export declare const APPROVAL_REQUEST_ID_PATTERN: RegExp;
export declare const APPROVAL_POLL_TOKEN_PATTERN: RegExp;
export declare const APPROVAL_IDEMPOTENCY_KEY_PATTERN: RegExp;
export declare const APPROVAL_STATUSES: readonly ["pending", "indeterminate", "approved", "denied", "expired", "cancelled"];
/**
 * Why this signed payload does not record a given approval, or null.
 *
 * Refuses a payload that records its approval as open or refused
 * (`approval_not_granted`, `assurance_decision_not_approved`) or as already used
 * (`approval_already_consumed`), and a payload that asks for an approval and
 * records none (`approval_not_recorded`). The payload is application-defined, so
 * a status that is not listed here, or an `authorization` block in another
 * vocabulary, records nothing.
 *
 * Null means the issuer signed that the approval was given, or that none was
 * needed. That is the issuer's statement. Only Class-A or quorum evidence
 * proves the person's own answer.
 *
 * `allowUnrecordedApproval: true` accepts a payload that asks for an approval and
 * records none. Use it when the approval is verified separately, or when the
 * issuer is known to sign only after the person has approved. It never waives a
 * recorded refusal.
 *
 * `allowConsumedApproval: true` is for a tool that only reads receipts, such as an
 * audit. Never set it in front of something that runs the action.
 *
 * Exported for custom verifiers. Call it only on a payload whose issuer
 * signature has been verified.
 */
export declare function recordedApprovalRefusal(payload: unknown, { allowUnrecordedApproval, allowConsumedApproval }?: {
    allowUnrecordedApproval?: boolean;
    allowConsumedApproval?: boolean;
}): {
    reason: string;
    detail: string;
} | null;
/**
 * Read the `audience` a relying party set: the value that names it in receipts, or
 * a list of the values it accepts. Leaving it out returns null.
 *
 * Anything but a non-empty string, or a non-empty list of them, throws here, when
 * the guard is built (`audience_option_invalid`). An empty value would otherwise
 * look like a setting and match nothing. The result is a copy: changing the
 * caller's list later changes no guard.
 */
export declare function pinnedAudience(options: unknown, caller: string): readonly string[] | null;
/**
 * Why this signed payload is not for the relying party that set `audience`, or null.
 *
 * A signature says who issued a receipt, not for whom. One issuer key can serve
 * many relying parties, so an issuer that does names the one it means in the signed
 * member `audience` (docs/trust-receipt-spec.md, section 2). Such a receipt counts
 * only where exactly that value was set: `audience_mismatch` otherwise, and
 * `audience_unpinned` where none was set. A payload that names no audience is
 * refused as `audience_missing` once one was set, and is accepted otherwise.
 *
 * Values are compared whole and unchanged. A member that is not a string names
 * nobody this can recognize, so it never matches.
 *
 * Exported for custom verifiers. Call it only on a payload whose issuer signature
 * has been verified.
 */
export declare function receiptAudienceRefusal(payload: unknown, audience?: string | readonly string[] | null): {
    reason: string;
    detail: string;
} | null;
export declare function approvalActionHash(action: unknown): string;
export declare function validateApprovalAuthorization(input: unknown): {
    ok: true;
    value: {
        authorization_endpoint: string;
        flow: typeof EP_APPROVAL_FLOW;
    };
} | {
    ok: false;
    reason: string;
};
export declare function validateRequiredFields(input: unknown): {
    ok: true;
    value: string[];
} | {
    ok: false;
    reason: string;
};
export declare function validateCaidSelector(input: unknown): {
    ok: true;
    value: {
        field: string;
    };
} | {
    ok: false;
    reason: string;
};
/**
 * Ask the pinned authorization service for a human approval of exactly this action.
 *
 * `challenge` is the `required` object of the answer 428, as it came. `action`,
 * `action_hash`, `required_fields` and `caid_selector` are taken from it. When it names no
 * digest, the digest is computed from `action`. When it names one that does not fit
 * `action`, nothing is sent (`action_hash_mismatch`). A member under a name that no answer
 * has is refused (`challenge_not_closed`).
 *
 * When the service refuses, the error is `approval_request_failed:<status>:<code>`, with the
 * service's own code, for example `approval_request_failed:422:second_approver_required`.
 */
export declare function beginReceiptApproval({ authorization, trustedAuthorization, challenge, action, approver_id, idempotency_key, requesterAuthorization, fetchImpl, }: {
    authorization: unknown;
    trustedAuthorization: unknown;
    challenge: unknown;
    action: unknown;
    approver_id: string;
    idempotency_key: string;
    requesterAuthorization: RequesterAuthorization;
    fetchImpl?: FetchLike;
}): Promise<JsonObject>;
export declare function pollReceiptApproval({ authorization, trustedAuthorization, request_id, poll_token, fetchImpl, }: {
    authorization: unknown;
    trustedAuthorization: unknown;
    request_id: string;
    poll_token: string;
    fetchImpl?: FetchLike;
}): Promise<JsonObject>;
export {};
//# sourceMappingURL=acquisition.d.ts.map