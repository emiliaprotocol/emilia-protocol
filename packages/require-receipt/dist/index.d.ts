export { EP_APPROVAL_FLOW, APPROVAL_REQUEST_ID_PATTERN, APPROVAL_POLL_TOKEN_PATTERN, APPROVAL_IDEMPOTENCY_KEY_PATTERN, APPROVAL_STATUSES, approvalActionHash, pinnedAudience, receiptAudienceRefusal, recordedApprovalRefusal, validateApprovalAuthorization, validateRequiredFields, validateCaidSelector, beginReceiptApproval, pollReceiptApproval, } from './acquisition.js';
type AnyRecord = Record<string, any>;
type AssuranceTier = 'software' | 'class_a' | 'quorum';
type AssuranceOptions = AnyRecord;
type ChallengeOptions = AnyRecord;
type VerifyOptions = AnyRecord;
type Selector = AnyRecord;
type ReceiptGateOptions = AnyRecord;
export declare const LEGACY_RECEIPT_REQUIRED_STATUS = 402;
export declare const RECEIPT_REQUIRED_STATUS = 428;
export declare const RECEIPT_REQUIRED_HEADER = "Receipt-Required";
export declare const RECEIPT_PROOF_HEADER = "X-EMILIA-Receipt";
export declare const ACTION_RISK_MANIFEST_VERSION = "EP-ACTION-RISK-MANIFEST-v0.1";
export declare const DEFAULT_ACTION_RISK_MANIFEST = "/.well-known/agent-actions.json";
export declare const ASSURANCE_TIERS: string[];
export declare const ASSURANCE_PROOF_VERSION = "EP-ASSURANCE-PROOF-v1";
export declare const MAX_RECEIPT_CARRIER_BYTES: number;
/**
 * Decode an HTTP/MCP receipt carrier without inheriting Buffer's permissive
 * base64 behavior. The bytes must use one canonical alphabet, be valid UTF-8,
 * contain strict JSON (no duplicate member names), and decode to an object.
 */
export declare function parseReceiptCarrier(value: unknown, { maxBytes }?: {
    maxBytes?: number;
}): AnyRecord | null;
/**
 * EP canonicalization profile: JCS over an I-JSON value subset. Signed receipt
 * payloads must contain only strings, booleans, null, arrays, objects, and safe
 * integers. Non-finite numbers, floats, BigInt, undefined, functions, and
 * symbols are rejected before signature verification so implementations never
 * diverge on canonical bytes.
 */
export declare function isCanonicalizable(value: any): boolean;
/**
 * Read the assurance level an operator requires, from `assuranceClass` or its
 * alias `assurance_class`. Leaving both out returns undefined, so each caller
 * keeps its own documented default. A level that is given must be exactly
 * `software`, `class_a` or `quorum`: `Class-A` or `Quorum` throws here, when the
 * guard is built, instead of quietly becoming the weakest level. The error's
 * `code` names the reason.
 */
export declare function requiredAssuranceClass(options: unknown, caller: string): AssuranceTier | undefined;
/**
 * Remove receipt transport fields before deriving executor-side action identity.
 * They carry authorization evidence; they are not material tool arguments and
 * must not let the proof change the action it is supposed to authorize.
 */
export declare function stripReceiptControlFields(value: any): any;
/** Capture the finite-JSON executor input once for bind-then-execute safety. */
export declare function snapshotToolArguments(value: any): any;
/**
 * Bind a base action name to the complete executor-side material payload.
 * Framework adapters use this instead of asking integrators to remember to add
 * an arguments hash themselves. Finite JSON numbers are accepted because tool
 * arguments commonly contain decimal quantities; every non-JSON or ambiguous
 * structure still fails closed in canonicalizeFiniteJson.
 */
export declare function bindExecutorAction(baseAction: string, material: any): string;
/** Bind one concrete tool occurrence to its full argument object. */
export declare function bindToolAction(toolName: string, args?: any, baseAction?: string, occurrenceId?: string | null): string;
/**
 * Decide whether a signed human context authorizes the action in `claim` now.
 *
 * A valid WebAuthn assertion proves only that a person signed some context. It
 * supports an approval only when that context (1) says `approved`, (2) is
 * inside its own signed validity window, and (3) commits to the exact action
 * being authorized. Callers verify the signature separately.
 *
 * @param {object} context the signed EP authorization context
 * @param {object} claim   the issuer-signed receipt claim
 * @param {object} [opts]
 * @param {()=>number} [opts.now=Date.now] trusted clock
 * @param {number} [opts.maxFutureSkewSec=60] tolerated issuer clock lead
 * @param {object} [opts.observedAction] action observed by the executor
 * @param {string[]} [opts.requiredFields] fields the approved action must carry
 * @param {boolean} [opts.allowSourceAction=true] accept a recomputable source action
 */
export declare function verifyApprovalBinding(context: any, claim: any, opts?: AnyRecord): {
    ok: true;
    reason: null;
    expiresAtMs: number;
    approvalId: string;
} | {
    ok: false;
    reason: string;
};
/**
 * Validate the quorum rule supplied by the relying party. The policy is a trust
 * input, not evidence: a receipt creator's own threshold or roster never
 * establishes the organization's actual two-person rule.
 */
export declare function validatePinnedQuorumPolicy(policy: AnyRecord): AnyRecord;
export declare function receiptAssuranceTier(doc: AnyRecord, opts?: AssuranceOptions): AssuranceTier;
export declare function evaluateReceiptAssurance(doc: AnyRecord, required?: string, opts?: AssuranceOptions): AnyRecord;
/** Build the compact Receipt-Required challenge header value for HTTP 428. */
export declare function receiptRequiredHeader(opts?: ChallengeOptions): string;
/**
 * Verify an EP-RECEIPT-v1 document.
 *
 * `claim.outcome` is the issuer's policy decision, not a human's answer. A
 * receipt that says `allow_with_signoff` is accepted only with the approval it
 * asks for. Either the signed payload records that it was given
 * (`authorization.status`, or an embedded signoff whose decision is `approved`),
 * or the receipt carries Class-A or quorum evidence that verifies against the
 * `approverKeys` pinned here. Otherwise it is refused: `approval_not_recorded`
 * when no approval is recorded, and `approval_not_granted` or
 * `assurance_decision_not_approved` when the payload records an open or refused
 * one. An approval that the payload records as used (`consumed`) is refused as
 * `approval_already_consumed`, whatever evidence comes with it.
 *
 * A recorded approval is the issuer's statement. To require the person's own
 * signature, enforce `assuranceClass: 'class_a'` or `'quorum'`
 * (`makeReceiptGate`, `requireEmiliaReceipt`, `evaluateReceiptAssurance`).
 *
 * An issuer that serves several relying parties with one key says in the signed
 * payload for whom a receipt is (`audience`). Such a receipt is accepted only when
 * `opts.audience` names exactly that value: see `receiptAudienceRefusal`.
 *
 * @param {object} doc the receipt document
 * @param {object} opts
 * @param {string[]} [opts.trustedKeys] base64url SPKI-DER public keys you trust as issuers
 * @param {string|string[]} [opts.audience] the value, or values, that name you in
 *   receipts. Required for an issuer that names an audience, such as the EMILIA
 *   hosted service. Once it is set, a receipt that names none is refused too.
 * @param {boolean} [opts.allowInlineKey=false] also accept the receipt's own inline key (proves integrity, NOT trust)
 * @param {string|null} [opts.action] require the receipt to be bound to this action_type
 * @param {number} [opts.maxAgeSec=900] reject receipts older than this many seconds; 0 switches the limit off
 * @param {()=>number} [opts.now=Date.now] trusted clock used for freshness
 * @param {string[]} [opts.allowedOutcomes=['allow','allow_with_signoff']] acceptable
 *   claim.outcome values
 * @param {boolean} [opts.allowUnrecordedApproval=false] accept `allow_with_signoff`
 *   without a recorded or verified approval, on the issuer's word. It never waives
 *   a recorded refusal.
 * @param {boolean} [opts.allowConsumedApproval=false] read a receipt whose approval
 *   has already been used. For audits and other tools that run nothing; never set
 *   it in front of an action.
 * @returns {{ok:boolean, reason?:string, detail?:string, outcome?:string, subject?:string, receipt_id?:string, signer?:string}}
 */
export declare function verifyEmiliaReceipt(doc: any, opts?: VerifyOptions): {
    ok: boolean;
    reason: string;
    detail?: undefined;
    outcome?: undefined;
    subject?: undefined;
    receipt_id?: undefined;
    signer?: undefined;
} | {
    ok: boolean;
    reason: string;
    detail: string;
    outcome?: undefined;
    subject?: undefined;
    receipt_id?: undefined;
    signer?: undefined;
} | {
    ok: boolean;
    outcome: any;
    subject: any;
    receipt_id: any;
    signer: string;
    reason?: undefined;
    detail?: undefined;
};
/**
 * Build the challenge body that tells an agent exactly what receipt to bring.
 *
 * Backward-compatible default: status 402, matching the original demand loop.
 * New Receipt Required rail: pass `{ status: 428 }` or `{ statusCode: 428 }`.
 */
export declare function receiptChallenge(action: string | null, reason: string, opts?: number | ChallengeOptions): {
    type: string;
    title: string;
    status: any;
    detail: string;
    required: {
        action: string | null;
        action_hash: any;
        manifest: any;
        status: any;
        challenge_header: string;
        proof_header: any;
        header: string;
        acceptable_issuers: any;
        assurance_class: any;
        quorum: any;
        max_age_sec: any;
        authorization: {
            authorization_endpoint: string;
            flow: typeof import("./acquisition.js").EP_APPROVAL_FLOW;
        } | null;
        required_fields: string[] | null;
        caid_selector: {
            field: string;
        } | null;
        how: string;
        learn_more: string;
    };
};
/** Validate a .well-known/agent-actions.json Action Risk Manifest. */
export declare function validateActionRiskManifest(manifest: AnyRecord): {
    ok: boolean;
    errors: string[];
};
type ActionRequirementResolution = {
    status: 'none';
    action: null;
} | {
    status: 'one';
    action: AnyRecord;
} | {
    status: 'ambiguous';
    action: null;
    action_ids: string[];
} | {
    status: 'conflict';
    action: null;
    action_ids: string[];
};
/**
 * Resolve every identity carried by a selector conjunctively. Independent
 * selector forms are redundant assertions about one action, never alternatives
 * where the first manifest entry wins. This makes a selector such as
 * `{ action_type: 'read.balance', tool: 'release_payment' }` an explicit
 * conflict instead of a pass-through downgrade.
 */
export declare function resolveActionRequirement(manifest: AnyRecord, selector?: Selector): ActionRequirementResolution;
/**
 * Find the single manifest entry consistently named by an action selector.
 * Selectors may use { id }, { action_type } / { action }, or protocol fields
 * such as { protocol: 'mcp', tool: 'release_payment' }. When more than one
 * identity form is present they must all resolve to the same entry.
 */
export declare function findActionRequirement(manifest: AnyRecord, selector?: Selector): AnyRecord | null;
/**
 * Express/Connect middleware: demand a valid EMILIA receipt for the route.
 * Throws when it is built with an assurance level that is not exactly
 * `software`, `class_a` or `quorum`, or with an `audience` that names nobody. Give
 * every route an `action`: without one it accepts a receipt for any action. An
 * `action` function that returns no name refuses the request (`action_not_named`).
 * @param {object} opts verify options + { action?: string | (req)=>string, statusCode?: 402|428 }
 */
export declare function requireEmiliaReceipt(opts?: ReceiptGateOptions): (req: AnyRecord, res: AnyRecord, next: () => unknown) => any;
/**
 * Receipt Required conformance harness. Exercises a guarded dispatcher against
 * the four normative behaviors and returns a structured report. The badge is
 * EARNED by passing this — never self-asserted. (Don't trust us; run the check.)
 *
 * Level RR-1 requires all of: a Receipt-Required challenge on a missing receipt,
 * the action running on a valid action-bound receipt, replay of the same receipt
 * refused (one-time consumption), and a forged receipt refused.
 *
 * @param {object} p
 * @param {(name:string, args:object, receipt:object|null)=>Promise<{status:number, body?:object}>} p.dispatch
 * @param {string} p.tool       receipt-required tool/route name to probe
 * @param {object} [p.args]     arguments passed to the tool
 * @param {string} p.action     canonical action_type the receipt must bind
 * @param {(action:string)=>(object|Promise<object>)} p.issueReceipt  mints a FRESH
 *   valid EP-RECEIPT-v1 bound to `action` (passed in) that this dispatcher accepts
 * @param {object} [p.manifest] optional Action Risk Manifest to validate
 * @returns {Promise<{level:string, passed:boolean, checks:object, detail:object}>}
 */
export declare function receiptRequiredConformance({ dispatch, tool, args, action, issueReceipt, manifest }: AnyRecord): Promise<{
    level: string;
    passed: boolean;
    checks: AnyRecord;
    detail: AnyRecord;
}>;
declare const requireReceiptExports: {
    verifyEmiliaReceipt: typeof verifyEmiliaReceipt;
    requireEmiliaReceipt: typeof requireEmiliaReceipt;
    receiptChallenge: typeof receiptChallenge;
    receiptRequiredHeader: typeof receiptRequiredHeader;
    validateActionRiskManifest: typeof validateActionRiskManifest;
    findActionRequirement: typeof findActionRequirement;
    resolveActionRequirement: typeof resolveActionRequirement;
    receiptRequiredConformance: typeof receiptRequiredConformance;
    bindExecutorAction: typeof bindExecutorAction;
    bindToolAction: typeof bindToolAction;
    stripReceiptControlFields: typeof stripReceiptControlFields;
    snapshotToolArguments: typeof snapshotToolArguments;
};
export default requireReceiptExports;
export { makeReceiptGate } from './gate.js';
export { canonicalizeFiniteJson, canonicalizeStrictJson, isStrictCanonicalJson, strictJsonGate, } from './strict-json.js';
export { serializeReceiptJws, verifyReceiptJws, deriveKid, JWS_PROFILE_VERSION, JWS_ALG, JWS_TYP, } from './jws.js';
//# sourceMappingURL=index.d.ts.map