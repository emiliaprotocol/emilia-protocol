import { receiptAudienceRefusal, recordedApprovalRefusal } from './acquisition.js';
export { receiptAudienceRefusal, recordedApprovalRefusal };
type JsonObject = Record<string, unknown>;
type HeaderValue = string | string[] | undefined;
type HeaderSource = Headers | Iterable<[string, string]> | Record<string, HeaderValue>;
export type EdgeRequestLike = {
    method?: unknown;
    url?: unknown;
    headers?: HeaderSource;
    body?: unknown;
    bodyByteLength?: unknown;
    clone?: () => {
        body?: ReadableStream<Uint8Array> | null;
    };
};
export type EdgeVerificationContext = {
    action: string;
    action_hash?: string;
    required_fields: string[];
    caid_selector?: {
        field: string;
    };
    observed_action?: JsonObject;
    /** The `audience` option, for a verifier that passes it to verifyEmiliaReceipt. */
    audience?: string[];
    request: {
        method: string;
        url: string;
        body_bytes: number;
    };
};
/**
 * `payload` is for a verifier whose carrier is not the base64 receipt itself: it
 * returns the signed payload it verified, and the approval rule reads that.
 */
export type EdgeVerificationResult = {
    ok: true;
    receipt_id?: string;
    receiptId?: string;
    action?: string;
    bound_action?: string;
    payload?: unknown;
} | {
    ok: false;
    reason?: string;
    [key: string]: unknown;
};
export type EdgeRefusal = {
    ok: false;
    status: 428;
    headers: Record<string, string>;
    body: {
        type: string;
        title: string;
        status: 428;
        detail: string;
        instance?: string;
        required: JsonObject;
        rejected?: {
            reason: string;
        };
    };
};
export type EdgeAllow = {
    ok: true;
    status: 200;
    upstream: {
        method: string;
        url: string;
        redirect: 'manual';
        remove_headers: string[];
        set_headers: Record<string, string>;
    };
    authorization: {
        action: string;
        receipt_id: string;
        consumption: 'consumed' | 'not_configured';
    };
};
export type EdgeDecision = EdgeRefusal | EdgeAllow;
export type ReceiptRequiredEdgeOptions = {
    action: string | ((request: EdgeRequestLike) => string | Promise<string>);
    actionHash?: string | ((request: EdgeRequestLike) => string | undefined | Promise<string | undefined>);
    projectAction?: (request: EdgeRequestLike) => JsonObject | Promise<JsonObject>;
    authorization: {
        authorization_endpoint: string;
        flow: 'EP-APPROVAL-v1';
    };
    requiredFields: string[];
    caidSelector?: {
        field: string;
    };
    manifestUrl?: string;
    assuranceClass?: 'software' | 'class_a' | 'quorum';
    maxAgeSec?: number;
    /**
     * The value, or values, that name you in receipts. An issuer that serves several
     * relying parties with one key, such as the EMILIA hosted service, says in every
     * receipt for whom it is, and only a value given here is accepted. Once it is set,
     * a receipt has to name one.
     */
    audience?: string | readonly string[];
    /**
     * Accept a receipt that asks for an approval and records none. Set it when
     * `verifyReceipt` verifies the approval itself (Class A or quorum). It waives no
     * recorded refusal and no approval that was already used.
     */
    allowUnrecordedApproval?: boolean;
    proofHeader?: string;
    maxHeaderBytes?: number;
    maxReceiptBytes?: number;
    maxBodyBytes?: number;
    verifyReceipt: (carrier: string, context: EdgeVerificationContext) => EdgeVerificationResult | Promise<EdgeVerificationResult>;
    consume?: (receiptId: string, context: EdgeVerificationContext) => boolean | Promise<boolean>;
};
/**
 * Create a reference edge authorization handler.
 *
 * The injected verifier MUST authenticate the receipt under relying-party pins
 * and bind it to `context.action`. The handler then applies
 * `receiptAudienceRefusal` and `recordedApprovalRefusal` to the receipt itself, so a
 * verifier that checks only the signature cannot let through a receipt that was
 * issued for somebody else, or an approval that was not given, was refused or
 * was already used. When `consume` is supplied it MUST perform a
 * durable atomic insert-if-absent and return exactly true only for the winner.
 * Omitting consumption is suitable for verification-only profiles, not for a
 * one-use irreversible consequence boundary.
 */
export declare function createReceiptRequiredEdgeHandler(options: ReceiptRequiredEdgeOptions): (request: EdgeRequestLike) => Promise<EdgeDecision>;
//# sourceMappingURL=edge.d.ts.map