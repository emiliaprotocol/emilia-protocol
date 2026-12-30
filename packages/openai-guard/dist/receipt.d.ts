/**
 * @emilia-protocol/openai-guard/receipt — EMILIA's real v1 signoff ceremony.
 *
 * Thin, faithful clients for the live v1 endpoints. tests/signoff-request-clients.test.ts
 * in the repository puts their requests to the real route handlers:
 *
 *   mintReceipt    → POST /api/v1/trust-receipts            (runs the verified policy engine server-side)
 *   requestSignoff → POST /api/v1/signoffs/request          (on a signoff_required receipt)
 *   approveSignoff → POST /api/v1/signoffs/{signoffId}/approve   (the named approver's own API key)
 *   rejectSignoff  → POST /api/v1/signoffs/{signoffId}/reject
 *
 * Flow: mint a pre-action receipt → if `signoff_required`, request signoff from a
 * named approver → that person decides on their own device, at
 * /signoff/{signoffId} → proceed. approveSignoff and rejectSignoff take an API key
 * in place of the device. That does not establish human presence, and the service
 * refuses it when the receipt requires Class A. Offline-verify a signed
 * EP-RECEIPT-v1 with @emilia-protocol/verify.
 *
 * Every call needs an EP API key (Authorization: Bearer …).
 */
type AnyRecord = Record<string, any>;
/**
 * Mint a pre-action trust receipt. The server runs the formally-verified
 * evaluateGuardPolicy and returns { receipt_id, decision, signoff_required,
 * action_hash, policy_hash, canonical_action, ... }.
 *
 * @param {object} o organization_id, action_type (a GUARD_ACTION_TYPES value),
 *   target_resource_id (all required); plus optional amount, currency,
 *   target_changed_fields, risk_flags, before_state, after_state, enforcement_mode.
 */
export declare function mintReceipt({ apiKey, base, fetchImpl, allowInsecureHttp, ...receipt }?: AnyRecord): Promise<AnyRecord>;
/**
 * Request signoff on a receipt that came back signoff_required=true.
 *
 * approver_id names the person who has to decide: the ID they enrolled with
 * (3-128 letters, digits or : _ . @ -). The service requires it, except for a
 * receipt minted with a quorum_policy, which names its own approvers.
 *
 * @param {{ apiKey?: string, base?: string, fetchImpl?: typeof fetch, allowInsecureHttp?: boolean, receipt_id?: string, approver_id?: string, comment?: string, expires_in_minutes?: number }} [o]
 */
export declare function requestSignoff({ apiKey, base, fetchImpl, allowInsecureHttp, receipt_id, approver_id, comment, expires_in_minutes }?: AnyRecord): Promise<AnyRecord>;
/**
 * The named approver approves the signoff with their own API key. This
 * software/API-key path enforces separation of duty, but does not prove human
 * presence. When the receipt requires Class A, the service refuses it and the
 * approver has to sign on their device.
 *
 * approved_action_hash is the action_hash of the receipt being approved.
 *
 * @param {{ apiKey?: string, base?: string, fetchImpl?: typeof fetch, allowInsecureHttp?: boolean, signoff_id?: string, approved_action_hash?: string, comment?: string }} [o]
 */
export declare function approveSignoff({ apiKey, base, fetchImpl, allowInsecureHttp, signoff_id, approved_action_hash, comment }?: AnyRecord): Promise<AnyRecord>;
/**
 * Reject a signoff, on the same terms as approveSignoff.
 *
 * @param {{ apiKey?: string, base?: string, fetchImpl?: typeof fetch, allowInsecureHttp?: boolean, signoff_id?: string, approved_action_hash?: string, comment?: string }} [o]
 */
export declare function rejectSignoff({ apiKey, base, fetchImpl, allowInsecureHttp, signoff_id, approved_action_hash, comment }?: AnyRecord): Promise<AnyRecord>;
/**
 * Offline-verify a signed EP-RECEIPT-v1 document. Kept optional so this package
 * stays dependency-free — install @emilia-protocol/verify to use it.
 */
export declare function verifyReceipt(doc: AnyRecord, publicKeyBase64url: string): Promise<any>;
declare const _default: {
    mintReceipt: typeof mintReceipt;
    requestSignoff: typeof requestSignoff;
    approveSignoff: typeof approveSignoff;
    rejectSignoff: typeof rejectSignoff;
    verifyReceipt: typeof verifyReceipt;
};
export default _default;
//# sourceMappingURL=receipt.d.ts.map