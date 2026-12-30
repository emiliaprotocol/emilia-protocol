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