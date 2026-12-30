/**
 * @emilia-protocol/require-receipt — the demand side of the network.
 * @license Apache-2.0
 *
 * One line that lets ANY service refuse an irreversible agent action unless it
 * arrives with a verifiable EMILIA Trust Receipt at the relying party's
 * configured assurance tier. A software-tier receipt is not proof that a named
 * human was present; Class-A/quorum profiles add that requirement. This is NOT auth ("who are you")
 * and NOT permissions ("are you allowed here"). It is *portable accountability
 * evidence the service keeps for its own liability*.
 *
 * When the receipt is missing, the service answers with a machine-readable
 * Receipt Required challenge and tells the agent exactly what to bring — so a
 * well-behaved agent obtains one and retries on its own. Existing callers keep
 * the 402 shape; new "Receipt Required" rails can opt into HTTP 428.
 *
 * Verification is offline Ed25519 over canonical JSON — same shape as
 * @emilia-protocol/verify. Zero network. Pin the issuer keys you trust.
 */
import crypto from 'node:crypto';
import { canonicalizeFiniteJson, canonicalizeStrictJson, isStrictCanonicalJson, strictJsonGate, } from './strict-json.js';
export { EP_APPROVAL_FLOW, APPROVAL_REQUEST_ID_PATTERN, APPROVAL_POLL_TOKEN_PATTERN, APPROVAL_IDEMPOTENCY_KEY_PATTERN, APPROVAL_STATUSES, approvalActionHash, pinnedAudience, receiptAudienceRefusal, recordedApprovalRefusal, validateApprovalAuthorization, validateRequiredFields, validateCaidSelector, beginReceiptApproval, pollReceiptApproval, } from './acquisition.js';
import { approvalActionHash, pinnedAudience, receiptAudienceRefusal, recordedApprovalRefusal, validateApprovalAuthorization, validateRequiredFields, validateCaidSelector, } from './acquisition.js';
export const LEGACY_RECEIPT_REQUIRED_STATUS = 402;
export const RECEIPT_REQUIRED_STATUS = 428;
export const RECEIPT_REQUIRED_HEADER = 'Receipt-Required';
export const RECEIPT_PROOF_HEADER = 'X-EMILIA-Receipt';
export const ACTION_RISK_MANIFEST_VERSION = 'EP-ACTION-RISK-MANIFEST-v0.1';
export const DEFAULT_ACTION_RISK_MANIFEST = '/.well-known/agent-actions.json';
export const ASSURANCE_TIERS = ['software', 'class_a', 'quorum'];
export const ASSURANCE_PROOF_VERSION = 'EP-ASSURANCE-PROOF-v1';
export const MAX_RECEIPT_CARRIER_BYTES = 8 * 1024 * 1024;
const ASSURANCE_RANK = { software: 0, class_a: 1, quorum: 2 };
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const RECEIPT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
// An Ed25519 signature is 64 bytes, so its one canonical base64url spelling is
// 86 characters, the last of which carries only two bits: A, Q, g or w. This is
// the encoding the core verifier requires (packages/verify decodeBase64url).
const ED25519_SIGNATURE_B64URL = /^[A-Za-z0-9_-]{85}[AQgw]$/;
// An Ed25519 SPKI is 44 bytes: 59 base64url characters, or 60 with padding.
const MAX_ED25519_SPKI_CHARS = 60;
/**
 * Decode an HTTP/MCP receipt carrier without inheriting Buffer's permissive
 * base64 behavior. The bytes must use one canonical alphabet, be valid UTF-8,
 * contain strict JSON (no duplicate member names), and decode to an object.
 */
export function parseReceiptCarrier(value, { maxBytes = MAX_RECEIPT_CARRIER_BYTES } = {}) {
    if (typeof value !== 'string' || value.length === 0)
        return null;
    if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0)
        return null;
    if (value.length > Math.ceil(maxBytes * 4 / 3) + 4)
        return null;
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(value) || value.length % 4 === 1)
        return null;
    const hasBase64url = /[-_]/.test(value);
    const hasBase64 = /[+/]/.test(value);
    if (hasBase64url && hasBase64)
        return null;
    const encoding = hasBase64url ? 'base64url' : 'base64';
    try {
        const bytes = Buffer.from(value, encoding);
        if (bytes.length === 0 || bytes.length > maxBytes)
            return null;
        const supplied = value.replace(/=+$/, '');
        const canonical = bytes.toString(encoding).replace(/=+$/, '');
        if (canonical !== supplied)
            return null;
        const text = RECEIPT_UTF8_DECODER.decode(bytes);
        if (!strictJsonGate(text).ok)
            return null;
        const parsed = JSON.parse(text);
        return isObject(parsed) ? parsed : null;
    }
    catch {
        return null;
    }
}
const canonicalize = canonicalizeStrictJson;
/**
 * EP canonicalization profile: JCS over an I-JSON value subset. Signed receipt
 * payloads must contain only strings, booleans, null, arrays, objects, and safe
 * integers. Non-finite numbers, floats, BigInt, undefined, functions, and
 * symbols are rejected before signature verification so implementations never
 * diverge on canonical bytes.
 */
export function isCanonicalizable(value) {
    return isStrictCanonicalJson(value);
}
/**
 * Parse a pinned base64url SPKI-DER public key into a KeyObject, cached by
 * string so a given key is parsed once (not once per verification). Beyond the
 * perf win this removes the per-key DER-parsing work from the verify loop,
 * shrinking the timing difference between "key matched early" and "key matched
 * late". Trusted keys are public, so this is defense-in-depth, not a
 * secret-dependent path. Returns null for an unparseable key (treated as "no
 * match"). Only pinned keys are cached: a receipt's own inline key is presenter
 * input and must not be retained.
 */
const _keyCache = new Map();
function parsePinnedKey(b64) {
    if (!_keyCache.has(b64))
        _keyCache.set(b64, parseSpkiKey(b64));
    return _keyCache.get(b64);
}
function parseSpkiKey(b64) {
    try {
        return crypto.createPublicKey({ key: Buffer.from(b64, 'base64url'), format: 'der', type: 'spki' });
    }
    catch {
        return null;
    }
}
/** Epoch milliseconds of an ISO timestamp, NaN for anything that is not a string. */
function parseInstant(value) {
    return typeof value === 'string' ? Date.parse(value) : Number.NaN;
}
/** Quote a claim member in a refusal detail without calling into the value. */
function quoteClaimMember(value) {
    return `"${typeof value === 'string' ? value : JSON.stringify(value)}"`;
}
function asChallengeOptions(opts) {
    if (!opts)
        return {};
    if (typeof opts === 'number')
        return { status: opts };
    return opts;
}
function quoteHeaderValue(value) {
    return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}
function definedEntries(obj) {
    return Object.entries(obj).filter(([, value]) => value !== undefined && value !== null && value !== false);
}
function isObject(v) {
    return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}
function isAssuranceClass(value) {
    return typeof value === 'string' && ASSURANCE_TIERS.includes(value);
}
/**
 * The level a verifier CREDITED. An unrecognized answer earns the lowest level,
 * so it can never satisfy a stronger requirement. A level somebody REQUIRES
 * goes through `requiredAssuranceClass` instead: there the lowest level is the
 * weakest check, so guessing it would fail open.
 */
function creditedAssuranceClass(value) {
    return isAssuranceClass(value) ? value : 'software';
}
/**
 * Read the assurance level an operator requires, from `assuranceClass` or its
 * alias `assurance_class`. Leaving both out returns undefined, so each caller
 * keeps its own documented default. A level that is given must be exactly
 * `software`, `class_a` or `quorum`: `Class-A` or `Quorum` throws here, when the
 * guard is built, instead of quietly becoming the weakest level. The error's
 * `code` names the reason.
 */
export function requiredAssuranceClass(options, caller) {
    const source = isObject(options) ? options : {};
    const given = [source.assuranceClass, source.assurance_class].filter((value) => value !== undefined);
    for (const value of given) {
        if (!isAssuranceClass(value)) {
            throw Object.assign(new TypeError(`${caller}: assurance_class_unknown: assuranceClass must be exactly "software", "class_a" or "quorum", not ${typeof value === 'string' ? JSON.stringify(value) : String(value)}`), { code: 'assurance_class_unknown' });
        }
    }
    if (given.length === 2 && given[0] !== given[1]) {
        throw Object.assign(new TypeError(`${caller}: assurance_class_conflict: assuranceClass and assurance_class name different levels`), { code: 'assurance_class_conflict' });
    }
    return given[0];
}
function b64urlDecode(value) {
    return Buffer.from(String(value || ''), 'base64url');
}
function sha256Bytes(value) {
    return crypto.createHash('sha256').update(value).digest();
}
function sha256Hex(value) {
    return crypto.createHash('sha256').update(value).digest('hex');
}
/**
 * Remove receipt transport fields before deriving executor-side action identity.
 * They carry authorization evidence; they are not material tool arguments and
 * must not let the proof change the action it is supposed to authorize.
 */
export function stripReceiptControlFields(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return value;
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError('action_binding_invalid');
    }
    const material = {};
    const controlFields = new Set(['__ep', 'emilia_receipt', 'emiliaReceipt']);
    for (const key of Reflect.ownKeys(value)) {
        if (typeof key !== 'string')
            throw new TypeError('action_binding_invalid');
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || descriptor.enumerable !== true || !('value' in descriptor)) {
            throw new TypeError('action_binding_invalid');
        }
        if (!controlFields.has(key))
            material[key] = descriptor.value;
    }
    return material;
}
/** Capture the finite-JSON executor input once for bind-then-execute safety. */
export function snapshotToolArguments(value) {
    return JSON.parse(canonicalizeFiniteJson(stripReceiptControlFields(value)));
}
/**
 * Bind a base action name to the complete executor-side material payload.
 * Framework adapters use this instead of asking integrators to remember to add
 * an arguments hash themselves. Finite JSON numbers are accepted because tool
 * arguments commonly contain decimal quantities; every non-JSON or ambiguous
 * structure still fails closed in canonicalizeFiniteJson.
 */
export function bindExecutorAction(baseAction, material) {
    if (typeof baseAction !== 'string' || baseAction.length === 0 || baseAction.length > 512) {
        throw new TypeError('action_binding_invalid');
    }
    const digest = sha256Hex(canonicalizeFiniteJson(material));
    return `${baseAction}:sha256:${digest}`;
}
/** Bind one concrete tool occurrence to its full argument object. */
export function bindToolAction(toolName, args = {}, baseAction = toolName, occurrenceId) {
    if (typeof toolName !== 'string' || toolName.length === 0 || toolName.length > 512) {
        throw new TypeError('action_binding_invalid');
    }
    if (occurrenceId !== undefined && occurrenceId !== null
        && (typeof occurrenceId !== 'string' || occurrenceId.length === 0 || occurrenceId.length > 512)) {
        throw new TypeError('action_binding_invalid');
    }
    return bindExecutorAction(baseAction, {
        tool: toolName,
        args: snapshotToolArguments(args),
        ...(occurrenceId == null ? {} : { occurrence_id: occurrenceId }),
    });
}
function proofContext(doc) {
    return {
        '@version': 'EP-ASSURANCE-CONTEXT-v1',
        receipt_id: doc?.payload?.receipt_id || null,
        claim_hash: `sha256:${sha256Hex(canonicalize(doc?.payload?.claim || {}))}`,
    };
}
function verifyEd25519Digest(signature, digest, publicKeyB64u) {
    try {
        const pub = crypto.createPublicKey({ key: b64urlDecode(publicKeyB64u), format: 'der', type: 'spki' });
        return crypto.verify(null, digest, pub, b64urlDecode(signature));
    }
    catch {
        return false;
    }
}
function spkiFingerprint(publicKeyB64u) {
    try {
        const key = crypto.createPublicKey({ key: b64urlDecode(publicKeyB64u), format: 'der', type: 'spki' });
        const der = key.export({ type: 'spki', format: 'der' });
        return sha256Hex(der);
    }
    catch {
        return null;
    }
}
function verifyWebAuthnDigest(webauthn, digest, publicKeyB64u, opts = {}) {
    try {
        if (!webauthn || typeof webauthn !== 'object')
            return false;
        const allowedOrigins = Array.isArray(opts.allowedOrigins)
            ? opts.allowedOrigins.filter((origin) => typeof origin === 'string' && origin.length > 0)
            : [];
        if (typeof opts.rpId !== 'string' || !opts.rpId || allowedOrigins.length === 0)
            return false;
        const authData = b64urlDecode(webauthn.authenticator_data);
        const clientDataBytes = b64urlDecode(webauthn.client_data_json);
        if (authData.length < 37)
            return false;
        const flags = authData[32];
        if ((flags & FLAG_UP) !== FLAG_UP || (flags & FLAG_UV) !== FLAG_UV)
            return false;
        const clientDataText = clientDataBytes.toString('utf8');
        if (!strictJsonGate(clientDataText).ok)
            return false;
        const clientData = JSON.parse(clientDataText);
        if (clientData.type !== 'webauthn.get')
            return false;
        if (clientData.challenge !== Buffer.from(digest).toString('base64url'))
            return false;
        if (!allowedOrigins.includes(clientData.origin) || clientData.crossOrigin === true)
            return false;
        const expectedRpIdHash = sha256Bytes(opts.rpId);
        if (!expectedRpIdHash.equals(authData.subarray(0, 32)))
            return false;
        const signedData = Buffer.concat([authData, sha256Bytes(clientDataBytes)]);
        const pub = crypto.createPublicKey({ key: b64urlDecode(publicKeyB64u), format: 'der', type: 'spki' });
        return crypto.verify('sha256', signedData, pub, b64urlDecode(webauthn.signature));
    }
    catch {
        return false;
    }
}
function normalizeApproverKeys(input) {
    if (!input || typeof input !== 'object')
        return {};
    return input;
}
/**
 * Find the pinned approver key that a receipt names. The name is presenter
 * input, so an empty name identifies nobody, and only entries the relying party
 * itself put into the directory count: a member the directory object merely
 * inherits was never pinned.
 */
function pinnedApproverEntry(directory, keyId) {
    if (typeof keyId !== 'string' || keyId.trim() === '' || !Object.hasOwn(directory, keyId))
        return null;
    const entry = directory[keyId];
    return isObject(entry) ? entry : null;
}
// Claim members that describe the approval or the issuer's envelope rather than
// the action itself. Everything else in a claim that carries no
// `canonical_action` is action material the human must have signed.
const APPROVAL_ENVELOPE_FIELDS = new Set([
    'outcome', 'approver', 'approver_key_id', 'approver_public_key', 'signoff', 'quorum',
]);
// EP-APPROVAL-v1 has the human sign a Trust Receipt action that restates the
// exact action under its own member names. Only a registered restatement can be
// compared, so an unregistered action type is refused rather than trusted.
const SOURCE_ACTION_RESTATEMENTS = Object.freeze({
    'payment.release': Object.freeze({
        source_action_type: 'large_payment_release',
        fields: Object.freeze({
            payment_instruction_id: 'target_resource_id',
            amount_usd: 'amount',
            currency: 'currency',
            counterparty_name: 'counterparty_name',
            beneficiary_account_hash: 'payment_destination_hash',
            action_caid: 'action_caid',
        }),
    }),
});
function sourceRestatesAction(source, action) {
    if (typeof action.action_type !== 'string'
        || !Object.hasOwn(SOURCE_ACTION_RESTATEMENTS, action.action_type))
        return false;
    const rule = SOURCE_ACTION_RESTATEMENTS[action.action_type];
    return source.action_type === rule.source_action_type
        && Object.entries(rule.fields).every(([exact, restated]) => Object.hasOwn(action, exact) && Object.hasOwn(source, restated)
            && sameJson(action[exact], source[restated]));
}
function normalizeSha256(value) {
    if (typeof value !== 'string')
        return null;
    const hex = value.replace(/^sha256:/, '').toLowerCase();
    return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
}
function actionDigest(action) {
    return sha256Hex(canonicalizeFiniteJson(action));
}
function sameJson(left, right) {
    return canonicalizeFiniteJson(left) === canonicalizeFiniteJson(right);
}
/**
 * Resolve the exact action object a human signature commits to, or null when no
 * action the relying party can recompute matches the signed digest. A digest
 * the issuer merely asserts is never enough: every accepted path hashes an
 * action object that is present here.
 */
function approvedActionFor(claim, signedHash, context, opts) {
    const canonicalAction = claim.canonical_action;
    if (canonicalAction !== undefined) {
        if (!isObject(canonicalAction))
            return null;
        const exactHash = actionDigest(canonicalAction);
        if (claim.action_hash !== undefined && normalizeSha256(claim.action_hash) !== exactHash)
            return null;
        if (signedHash === exactHash)
            return canonicalAction;
        // EP-APPROVAL-v1: the human signs a source Trust Receipt action whose
        // acquisition scope commits to the exact action. The source action must
        // travel with the receipt so this link is recomputed, not trusted.
        const source = claim.source_receipt_action;
        if (opts.allowSourceAction === false || !isObject(source)
            || normalizeSha256(claim.source_receipt_action_hash) !== signedHash
            || actionDigest(source) !== signedHash
            || !isObject(source.acquisition_scope)
            || normalizeSha256(source.acquisition_scope.action_hash) !== exactHash
            || !sourceRestatesAction(source, canonicalAction)
            || claim.approver !== context.approver)
            return null;
        return canonicalAction;
    }
    // A source digest with no recomputable link to an exact action binds nothing.
    if (claim.source_receipt_action_hash !== undefined || claim.source_receipt_action !== undefined)
        return null;
    const material = Object.fromEntries(Object.entries(claim).filter(([key]) => !APPROVAL_ENVELOPE_FIELDS.has(key)));
    if (actionDigest(material) === signedHash)
        return material;
    if (isObject(opts.observedAction) && actionDigest(opts.observedAction) === signedHash) {
        return opts.observedAction;
    }
    return null;
}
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
export function verifyApprovalBinding(context, claim, opts = {}) {
    try {
        if (!isObject(context) || !isObject(claim)) {
            return { ok: false, reason: 'assurance_context_mismatch' };
        }
        // The outer issuer's allow_with_signoff is not the human's decision. Only
        // the explicit affirmative value inside the signed context approves.
        if (context.decision !== 'approved') {
            return { ok: false, reason: 'assurance_decision_not_approved' };
        }
        const now = opts.now === undefined ? Date.now : opts.now;
        const nowMs = typeof now === 'function' ? now() : Number.NaN;
        const skewMs = (opts.maxFutureSkewSec ?? 60) * 1000;
        const issuedAtMs = typeof context.issued_at === 'string' ? Date.parse(context.issued_at) : Number.NaN;
        const expiresAtMs = typeof context.expires_at === 'string' ? Date.parse(context.expires_at) : Number.NaN;
        if (!Number.isFinite(nowMs) || !Number.isFinite(skewMs) || skewMs < 0
            || !Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || issuedAtMs >= expiresAtMs) {
            return { ok: false, reason: 'assurance_approval_window_invalid' };
        }
        if (nowMs >= expiresAtMs)
            return { ok: false, reason: 'assurance_approval_expired' };
        if (nowMs < issuedAtMs - skewMs)
            return { ok: false, reason: 'assurance_approval_not_yet_valid' };
        const signedHash = normalizeSha256(context.action_hash);
        const action = signedHash ? approvedActionFor(claim, signedHash, context, opts) : null;
        if (!action || typeof action.action_type !== 'string' || action.action_type !== claim.action_type) {
            return { ok: false, reason: 'assurance_action_mismatch' };
        }
        // A claim cannot restate a signed member with a different value, and every
        // field the relying party treats as material must be one the human signed.
        for (const [key, value] of Object.entries(claim)) {
            if (Object.hasOwn(action, key) && !APPROVAL_ENVELOPE_FIELDS.has(key) && !sameJson(action[key], value)) {
                return { ok: false, reason: 'assurance_action_mismatch' };
            }
        }
        const requiredFields = Array.isArray(opts.requiredFields) ? opts.requiredFields : [];
        if (requiredFields.some((field) => !Object.hasOwn(action, String(field)))) {
            return { ok: false, reason: 'assurance_action_mismatch' };
        }
        // The approval's own identity: the digest the approver's device signed. A
        // receipt id is chosen by the issuer, so one-time use must key on this too.
        return { ok: true, reason: null, expiresAtMs, approvalId: `sha256:${actionDigest(context)}` };
    }
    catch {
        return { ok: false, reason: 'assurance_action_mismatch' };
    }
}
function verifyEmbeddedClassASignoff(doc, opts = {}) {
    const payload = doc?.payload;
    const signoff = payload?.signoff || payload?.claim?.signoff;
    const keyId = payload?.approver_key_id || payload?.claim?.approver_key_id;
    const keys = normalizeApproverKeys(opts.approverKeys || opts.approver_keys);
    const entry = pinnedApproverEntry(keys, keyId);
    if (!isObject(signoff) || !entry || entry.key_class !== 'A'
        || typeof entry.public_key !== 'string') {
        return { ok: false, tier: 'software', reason: 'assurance_proof_required' };
    }
    const approver = signoff.context?.approver;
    if (typeof approver !== 'string' || approver !== entry.approver_id
        || payload?.claim?.approver !== approver) {
        return { ok: false, tier: 'software', reason: 'assurance_context_mismatch' };
    }
    const binding = verifyApprovalBinding(signoff.context, payload.claim, {
        now: opts.now,
        maxFutureSkewSec: opts.maxFutureSkewSec,
        observedAction: opts.observedAction,
        requiredFields: opts.requiredFields ?? opts.required_fields,
    });
    if (!binding.ok)
        return { ok: false, tier: 'software', reason: binding.reason };
    try {
        const digest = sha256Bytes(canonicalize(signoff.context));
        const valid = verifyWebAuthnDigest(signoff.webauthn, digest, entry.public_key, opts);
        return valid
            ? {
                ok: true, tier: 'class_a', reason: 'embedded_class_a_signoff_verified',
                approvers: [approver], approvalExpiresAtMs: binding.expiresAtMs, approvalId: binding.approvalId,
            }
            : { ok: false, tier: 'software', reason: 'assurance_proof_invalid' };
    }
    catch {
        return { ok: false, tier: 'software', reason: 'assurance_proof_invalid' };
    }
}
/**
 * Validate the quorum rule supplied by the relying party. The policy is a trust
 * input, not evidence: a receipt creator's own threshold or roster never
 * establishes the organization's actual two-person rule.
 */
export function validatePinnedQuorumPolicy(policy) {
    if (!isObject(policy))
        return { ok: false, reason: 'quorum_policy_required' };
    if (policy.mode !== 'threshold' && policy.mode !== 'ordered') {
        return { ok: false, reason: 'quorum_policy_invalid_mode' };
    }
    const approvers = Array.isArray(policy.approvers) ? policy.approvers : [];
    if (approvers.length < 2 || approvers.some((entry) => !isObject(entry)
        || typeof entry.approver !== 'string' || !entry.approver
        || typeof entry.role !== 'string' || !entry.role)) {
        return { ok: false, reason: 'quorum_policy_invalid_roster' };
    }
    const people = approvers.map((entry) => entry.approver);
    const slots = approvers.map((entry) => `${entry.role}\u0000${entry.approver}`);
    if (new Set(people).size !== people.length || new Set(slots).size !== slots.length) {
        return { ok: false, reason: 'quorum_policy_duplicate_roster_entry' };
    }
    if (policy.distinct_humans === false) {
        return { ok: false, reason: 'quorum_policy_distinct_humans_required' };
    }
    const required = policy.mode === 'ordered' ? approvers.length : policy.required;
    if (!Number.isInteger(required) || required < 2 || required > approvers.length) {
        return { ok: false, reason: 'quorum_policy_invalid_threshold' };
    }
    if (policy.window_sec !== undefined
        && (!Number.isSafeInteger(policy.window_sec) || policy.window_sec <= 0)) {
        return { ok: false, reason: 'quorum_policy_invalid_window' };
    }
    return { ok: true, reason: null, policy, required, approvers };
}
function verifyPinnedAssuranceProof(doc, opts = {}) {
    const proof = doc?.payload?.assurance_proof || doc?.assurance_proof;
    if (!proof || typeof proof !== 'object')
        return { ok: false, tier: 'software', reason: 'assurance_proof_required' };
    if (proof['@version'] !== ASSURANCE_PROOF_VERSION) {
        return { ok: false, tier: 'software', reason: 'assurance_proof_bad_version' };
    }
    const approverKeys = normalizeApproverKeys(opts.approverKeys || opts.approver_keys);
    const signoffs = Array.isArray(proof.signoffs) ? proof.signoffs : [];
    if (!signoffs.length)
        return { ok: false, tier: 'software', reason: 'assurance_proof_missing_signoffs' };
    const context = proofContext(doc);
    const contextHash = `sha256:${sha256Hex(canonicalize(context))}`;
    if (proof.context_hash && proof.context_hash !== contextHash) {
        return { ok: false, tier: 'software', reason: 'assurance_context_mismatch' };
    }
    const digest = Buffer.from(contextHash.replace(/^sha256:/, ''), 'hex');
    const valid = [];
    for (const s of signoffs) {
        const keyId = s?.approver_key_id;
        const entry = pinnedApproverEntry(approverKeys, keyId);
        if (!entry?.public_key)
            continue;
        // The pinned directory entry is authoritative. A presenter-controlled
        // key_class must never upgrade a software key into a human ceremony.
        const keyClass = entry.key_class === 'A' ? 'A' : 'B';
        const ok = keyClass === 'A'
            ? verifyWebAuthnDigest(s.webauthn, digest, entry.public_key, opts)
            : verifyEd25519Digest(s.signature, digest, entry.public_key);
        if (!ok)
            continue;
        const keyFingerprint = spkiFingerprint(entry.public_key);
        if (!keyFingerprint)
            continue;
        // Distinctness MUST key on the PINNED SIGNING KEY (approver_key_id), never the
        // attacker-controlled `approver` label. One key signing the same digest twice
        // under two names is ONE approver — it must not inflate the quorum count and
        // satisfy a two-person rule with a single key.
        valid.push({
            keyId,
            keyFingerprint,
            approver: typeof entry.approver_id === 'string' && entry.approver_id ? entry.approver_id : null,
            keyClass,
        });
    }
    if (!valid.length)
        return { ok: false, tier: 'software', reason: 'assurance_proof_invalid' };
    const classA = valid.filter((entry) => entry.keyClass === 'A');
    const claimedApprover = doc?.payload?.claim?.approver;
    if (claimedApprover !== undefined
        && (typeof claimedApprover !== 'string' || !claimedApprover
            || !classA.some((entry) => entry.approver === claimedApprover))) {
        return {
            ok: false,
            tier: 'software',
            reason: 'assurance_claimed_approver_mismatch',
            approvers: classA.map((entry) => entry.approver).filter(Boolean),
        };
    }
    const policyCheck = validatePinnedQuorumPolicy(opts.quorumPolicy || opts.quorum_policy);
    if (policyCheck.ok && policyCheck.policy.mode === 'threshold') {
        const eligible = new Set(policyCheck.approvers.map((entry) => entry.approver));
        const admitted = valid.filter((entry) => entry.keyClass === 'A'
            && entry.approver && eligible.has(entry.approver));
        // A single SPKI registered under two key IDs is still one signing key.
        const distinctKeys = new Set(admitted.map((entry) => entry.keyFingerprint));
        const distinctHumans = new Set(admitted.map((entry) => entry.approver));
        if (distinctKeys.size >= policyCheck.required && distinctHumans.size >= policyCheck.required) {
            return {
                ok: true,
                tier: 'quorum',
                reason: 'assurance_proof_verified_against_pinned_policy',
                approvers: [...distinctHumans],
            };
        }
    }
    if (classA.length) {
        return {
            ok: true,
            tier: 'class_a',
            reason: 'assurance_proof_verified',
            approvers: [...new Set(classA.map((entry) => entry.approver).filter(Boolean))],
        };
    }
    return { ok: true, tier: 'software', reason: 'assurance_proof_verified', approvers: [] };
}
function normalizeVerifierResult(result) {
    if (result && typeof result === 'object') {
        return {
            // Elevated assurance is a positive security decision. Missing `ok` is
            // malformed, never implicit success.
            ok: result.ok === true,
            tier: creditedAssuranceClass(result.tier || result.have || result.assuranceClass),
            reason: result.reason || 'custom_assurance_verifier',
        };
    }
    return { ok: false, tier: 'software', reason: 'custom_assurance_result_invalid' };
}
function invokeCustomAssurance(verifier, doc, requiredTier) {
    try {
        return normalizeVerifierResult(verifier(doc, { requiredTier }));
    }
    catch {
        return { ok: false, tier: 'software', reason: 'assurance_verification_failed' };
    }
}
export function receiptAssuranceTier(doc, opts = {}) {
    const custom = typeof opts.verifyAssurance === 'function'
        ? invokeCustomAssurance(opts.verifyAssurance, doc, 'quorum')
        : null;
    if (custom?.ok)
        return custom.tier;
    const proof = verifyPinnedAssuranceProof(doc, opts);
    if (proof.ok)
        return proof.tier;
    return verifyEmbeddedClassASignoff(doc, opts).tier;
}
export function evaluateReceiptAssurance(doc, required, opts = {}) {
    const need = required === undefined ? 'software' : required;
    // A required level nobody recognizes is not the weakest level. Refuse it by
    // name; nothing the receipt carries can satisfy it.
    if (!isAssuranceClass(need)) {
        return { ok: false, have: 'software', need, reason: 'assurance_class_unknown', approvers: [] };
    }
    if (need === 'software')
        return { ok: true, have: 'software', need, reason: 'software_receipt' };
    const custom = typeof opts.verifyAssurance === 'function'
        ? invokeCustomAssurance(opts.verifyAssurance, doc, need)
        : null;
    if (need === 'quorum' && !custom) {
        const policy = validatePinnedQuorumPolicy(opts.quorumPolicy || opts.quorum_policy);
        if (!policy.ok) {
            const lower = verifyPinnedAssuranceProof(doc, { ...opts, quorumPolicy: null, quorum_policy: null });
            return { ok: false, have: creditedAssuranceClass(lower.tier), need, reason: policy.reason };
        }
    }
    const pinned = custom || verifyPinnedAssuranceProof(doc, opts);
    const hasEmbeddedSignoff = isObject(doc?.payload?.signoff || doc?.payload?.claim?.signoff);
    const proof = pinned.ok || !hasEmbeddedSignoff
        ? pinned
        : verifyEmbeddedClassASignoff(doc, opts);
    const have = creditedAssuranceClass(proof.tier);
    const rankOk = (ASSURANCE_RANK[have] ?? 0) >= (ASSURANCE_RANK[need] ?? 0);
    return {
        ok: proof.ok === true && rankOk,
        have,
        need,
        reason: proof.ok === true && !rankOk ? 'assurance_too_low' : (proof.reason || (proof.ok ? 'assurance_ok' : 'assurance_proof_required')),
        approvers: Array.isArray(proof.approvers) ? proof.approvers : [],
        // Present only when an embedded human approval earned the tier: callers that
        // wait between this check and the effect must re-check this deadline.
        ...(typeof proof.approvalExpiresAtMs === 'number' ? { approvalExpiresAtMs: proof.approvalExpiresAtMs } : {}),
        ...(typeof proof.approvalId === 'string' ? { approvalId: proof.approvalId } : {}),
    };
}
function challengeHeaderParams(opts = {}) {
    const authorization = opts.authorization === undefined
        ? null
        : validateApprovalAuthorization(opts.authorization);
    if (authorization && !authorization.ok)
        throw new Error(authorization.reason);
    const requiredFields = opts.requiredFields === undefined && opts.required_fields === undefined
        ? null
        : validateRequiredFields(opts.requiredFields ?? opts.required_fields);
    if (requiredFields && !requiredFields.ok)
        throw new Error(requiredFields.reason);
    const caidSelector = opts.caidSelector === undefined && opts.caid_selector === undefined
        ? null
        : validateCaidSelector(opts.caidSelector ?? opts.caid_selector);
    if (caidSelector && !caidSelector.ok)
        throw new Error(caidSelector.reason);
    return definedEntries({
        action: opts.action,
        action_hash: opts.actionHash,
        manifest: opts.manifestUrl || opts.manifest,
        proof: opts.proofHeader || RECEIPT_PROOF_HEADER,
        profile: opts.profile || 'EP-RECEIPT-v1',
        assurance: opts.assuranceClass,
        quorum: opts.quorum ? JSON.stringify(opts.quorum) : null,
        max_age: Number.isFinite(opts.maxAgeSec) ? String(opts.maxAgeSec) : null,
        authorization_endpoint: authorization?.ok ? authorization.value.authorization_endpoint : null,
        flow: authorization?.ok ? authorization.value.flow : null,
        required_fields: requiredFields?.ok ? JSON.stringify(requiredFields.value) : null,
        caid_selector: caidSelector?.ok ? JSON.stringify(caidSelector.value) : null,
    });
}
/** Build the compact Receipt-Required challenge header value for HTTP 428. */
export function receiptRequiredHeader(opts = {}) {
    return challengeHeaderParams(opts)
        .map(([key, value]) => `${key}="${quoteHeaderValue(value)}"`)
        .join(', ');
}
/**
 * Does the receipt carry Class-A or quorum evidence that verifies against the
 * approver keys the relying party pinned? Evidence that cannot be evaluated
 * proves nothing.
 */
function carriesVerifiedApproval(doc, opts) {
    try {
        return receiptAssuranceTier(doc, opts) !== 'software';
    }
    catch {
        return false;
    }
}
/** At Class A and quorum the approval itself is verified, so no record is needed. */
const verifiesApproval = (tier) => tier === 'class_a' || tier === 'quorum';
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
export function verifyEmiliaReceipt(doc, opts = {}) {
    const { trustedKeys = [], allowInlineKey = false, action = null, maxAgeSec = 900, now = Date.now, allowedOutcomes = ['allow', 'allow_with_signoff'], actionHash = null, requiredFields = null, required_fields = null, caidSelector = null, caid_selector = null, maxFutureSkewSec = 60, allowUnrecordedApproval = false, allowConsumedApproval = false, audience = null } = opts;
    if (!doc || doc['@version'] !== 'EP-RECEIPT-v1' || !doc.payload || !doc.signature?.value) {
        return { ok: false, reason: 'malformed_receipt' };
    }
    // This unsigned label must name the only algorithm EP-RECEIPT-v1 defines.
    // Match the core verifier's case-insensitive Ed25519 spelling policy.
    if (typeof doc.signature.algorithm !== 'string'
        || doc.signature.algorithm.toLowerCase() !== 'ed25519') {
        return { ok: false, reason: 'unsupported_signature_algorithm' };
    }
    // The signature and the inline key are unsigned, so settle their type and size
    // here, before anything decodes them: Buffer.from() also accepts any object
    // with a `length` and allocates that many bytes for it.
    const signature = doc.signature.value;
    if (typeof signature !== 'string' || !ED25519_SIGNATURE_B64URL.test(signature)) {
        return { ok: false, reason: 'bad_signature_encoding' };
    }
    const inlineKey = allowInlineKey && doc.public_key ? doc.public_key : null;
    if (inlineKey !== null && (typeof inlineKey !== 'string' || inlineKey.length > MAX_ED25519_SPKI_CHARS)) {
        return { ok: false, reason: 'malformed_receipt' };
    }
    const payload = doc.payload;
    if (!isCanonicalizable(payload)) {
        return { ok: false, reason: 'payload_outside_ijson_profile' };
    }
    const candidates = [...trustedKeys];
    if (inlineKey !== null)
        candidates.push(inlineKey);
    if (candidates.length === 0)
        return { ok: false, reason: 'no_trusted_keys_configured' };
    const data = Buffer.from(canonicalize(payload), 'utf8');
    const sig = Buffer.from(signature, 'base64url');
    let signer = null;
    for (const k of candidates) {
        // cached parse — avoids per-call DER parsing + the timing variance it adds
        const pub = k === inlineKey ? parseSpkiKey(k) : parsePinnedKey(k);
        // crypto.verify(null, ...) dispatches on the key type; accepting another
        // key would silently verify a different algorithm from this profile.
        if (!pub || pub.asymmetricKeyType !== 'ed25519')
            continue;
        try {
            if (crypto.verify(null, data, pub, sig)) {
                signer = k;
                break;
            }
        }
        catch { /* try next key */ }
    }
    if (!signer)
        return { ok: false, reason: 'untrusted_or_invalid_signature' };
    // The key says who issued the receipt. Only the audience says for whom.
    const forSomebodyElse = receiptAudienceRefusal(payload, audience);
    if (forSomebodyElse)
        return { ok: false, reason: forSomebodyElse.reason, detail: forSomebodyElse.detail };
    // Freshness fail-closed: when a max age is enforced, a receipt MUST carry a
    // parseable created_at. A missing or unparseable created_at is treated as
    // EXPIRED (not skipped) so an undated receipt can never slip past the age
    // gate — matching what /api/v1/guarded enforces on the demand side.
    const nowMs = typeof now === 'function' ? now() : Number.NaN;
    // 0, null and false switch the age limit off. Every other value is a limit, and
    // one that cannot be compared, such as NaN from an unset variable, admits nothing.
    const ageLimit = maxAgeSec;
    if (ageLimit !== 0 && ageLimit !== null && ageLimit !== false) {
        const ageSec = (nowMs - parseInstant(payload.created_at)) / 1000;
        if (!Number.isFinite(ageSec) || !(ageSec <= ageLimit)) {
            if (Number.isNaN(Number(ageLimit)))
                return { ok: false, reason: 'receipt_expired', detail: 'maxAgeSec is not a number of seconds' };
            return { ok: false, reason: 'receipt_expired' };
        }
        if (!Number.isFinite(maxFutureSkewSec) || maxFutureSkewSec < 0 || ageSec < -maxFutureSkewSec) {
            return { ok: false, reason: 'receipt_not_yet_valid' };
        }
    }
    // A signed terminal expiry is an absolute validity boundary. Disabling the
    // relative-age policy must never revive a receipt after that boundary.
    if (payload.expires_at !== undefined) {
        const expiresAt = parseInstant(payload.expires_at);
        if (!Number.isFinite(nowMs) || !Number.isFinite(expiresAt) || nowMs >= expiresAt) {
            return { ok: false, reason: 'receipt_expired' };
        }
    }
    if (action && payload.claim?.action_type !== action) {
        return { ok: false, reason: 'action_mismatch', detail: `receipt is for ${quoteClaimMember(payload.claim?.action_type)}, required "${action}"` };
    }
    const expectedFields = requiredFields ?? required_fields;
    const expectedCaidSelector = caidSelector ?? caid_selector;
    if (actionHash || expectedFields || expectedCaidSelector) {
        const signedAction = payload.claim?.canonical_action;
        if (!isObject(signedAction))
            return { ok: false, reason: 'signed_action_required' };
        let computedActionHash;
        try {
            computedActionHash = approvalActionHash(signedAction);
        }
        catch {
            return { ok: false, reason: 'signed_action_invalid' };
        }
        const claimHash = typeof payload.claim?.action_hash === 'string'
            ? `sha256:${payload.claim.action_hash.replace(/^sha256:/, '').toLowerCase()}`
            : null;
        if (!claimHash || claimHash !== computedActionHash) {
            return { ok: false, reason: 'signed_action_hash_mismatch' };
        }
        if (actionHash && actionHash !== computedActionHash) {
            return { ok: false, reason: 'action_hash_mismatch' };
        }
        if (expectedFields) {
            const checkedFields = validateRequiredFields(expectedFields);
            if (!checkedFields.ok)
                return { ok: false, reason: checkedFields.reason };
            for (const field of checkedFields.value) {
                if (!Object.prototype.hasOwnProperty.call(signedAction, field)
                    || signedAction[field] === undefined) {
                    return { ok: false, reason: 'signed_action_required_field_missing', detail: field };
                }
            }
        }
        if (expectedCaidSelector) {
            const checkedSelector = validateCaidSelector(expectedCaidSelector);
            if (!checkedSelector.ok)
                return { ok: false, reason: checkedSelector.reason };
            const caid = signedAction[checkedSelector.value.field];
            if (typeof caid !== 'string'
                || !/^canactid:1:[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)*\.[1-9][0-9]*:[a-z0-9]+(?:-[a-z0-9]+)*:[A-Za-z0-9_-]{43}$/.test(caid)) {
                return { ok: false, reason: 'signed_action_caid_invalid' };
            }
        }
    }
    const outcome = payload.claim?.outcome;
    if (allowedOutcomes && !allowedOutcomes.includes(outcome)) {
        return { ok: false, reason: 'outcome_not_accepted', detail: `outcome ${quoteClaimMember(outcome)} not in [${allowedOutcomes.join(', ')}]` };
    }
    // `deny` and `observe` never authorize: a caller that accepts one is reading a
    // record, not relying on an approval. Anything else must carry the approval its
    // outcome asks for, and must not contradict it.
    const refusal = outcome === 'deny' || outcome === 'observe'
        ? null
        : recordedApprovalRefusal(payload, { allowUnrecordedApproval, allowConsumedApproval });
    if (refusal && !(refusal.reason === 'approval_not_recorded' && carriesVerifiedApproval(doc, opts))) {
        return { ok: false, ...refusal };
    }
    return { ok: true, outcome, subject: payload.subject, receipt_id: payload.receipt_id, signer: `${signer.slice(0, 16)}…` };
}
/**
 * Build the challenge body that tells an agent exactly what receipt to bring.
 *
 * Backward-compatible default: status 402, matching the original demand loop.
 * New Receipt Required rail: pass `{ status: 428 }` or `{ statusCode: 428 }`.
 */
export function receiptChallenge(action, reason, opts = {}) {
    const o = asChallengeOptions(opts);
    const status = o.statusCode || o.status || LEGACY_RECEIPT_REQUIRED_STATUS;
    const proofHeader = o.proofHeader || RECEIPT_PROOF_HEADER;
    const authorization = o.authorization === undefined
        ? null
        : validateApprovalAuthorization(o.authorization);
    if (authorization && !authorization.ok)
        throw new Error(authorization.reason);
    const requiredFields = o.requiredFields === undefined && o.required_fields === undefined
        ? null
        : validateRequiredFields(o.requiredFields ?? o.required_fields);
    if (requiredFields && !requiredFields.ok)
        throw new Error(requiredFields.reason);
    const caidSelector = o.caidSelector === undefined && o.caid_selector === undefined
        ? null
        : validateCaidSelector(o.caidSelector ?? o.caid_selector);
    if (caidSelector && !caidSelector.ok)
        throw new Error(caidSelector.reason);
    return {
        type: 'https://emiliaprotocol.ai/errors/emilia_receipt_required',
        title: 'EMILIA Receipt Required',
        status,
        detail: reason || 'This action requires an accountable, verifiable authorization receipt.',
        required: {
            action: action || null,
            action_hash: o.actionHash || null,
            manifest: o.manifestUrl || o.manifest || null,
            status,
            challenge_header: RECEIPT_REQUIRED_HEADER,
            proof_header: proofHeader,
            header: `${proofHeader}: base64(<EP-RECEIPT-v1 JSON>)`,
            acceptable_issuers: o.acceptableIssuers || o.issuers || null,
            assurance_class: o.assuranceClass || null,
            quorum: o.quorum || null,
            max_age_sec: Number.isFinite(o.maxAgeSec) ? o.maxAgeSec : null,
            authorization: authorization?.ok ? { ...authorization.value } : null,
            required_fields: requiredFields?.ok ? [...requiredFields.value] : null,
            caid_selector: caidSelector?.ok ? { ...caidSelector.value } : null,
            how: authorization?.ok
                ? `POST the exact challenged action to the authorization endpoint using ${authorization.value.flow}, poll with the returned private token, then retry with the approved receipt.`
                : 'Obtain a receipt (run emilia-gate, the SDK, or POST /api/trust/gate), then resend with the header.',
            learn_more: 'https://www.emiliaprotocol.ai/agent-guard',
        },
    };
}
const LEGACY_MANIFEST_MATCH_FIELDS = Object.freeze(['protocol', 'tool', 'method', 'path']);
function normalizedLegacyManifestMatch(action) {
    if (!isObject(action?.match))
        return null;
    const normalized = {};
    for (const key of LEGACY_MANIFEST_MATCH_FIELDS) {
        if (!Object.prototype.hasOwnProperty.call(action.match, key))
            continue;
        const value = action.match[key];
        if (typeof value === 'string' && value.length > 0)
            normalized[key] = value;
    }
    return normalized;
}
function legacyManifestSelectorsOverlap(left, right) {
    const a = normalizedLegacyManifestMatch(left);
    const b = normalizedLegacyManifestMatch(right);
    if (!a || !b)
        return false;
    const shared = Object.keys(a).filter((key) => Object.prototype.hasOwnProperty.call(b, key));
    // A selector is a conjunction of its fields. With no conflicting shared
    // field, one incoming action can satisfy both entries (including subset and
    // disjoint selector shapes), so the manifest does not name one policy.
    return shared.every((key) => a[key] === b[key]);
}
/** Validate a .well-known/agent-actions.json Action Risk Manifest. */
export function validateActionRiskManifest(manifest) {
    const errors = [];
    if (!isObject(manifest)) {
        return { ok: false, errors: ['manifest must be an object'] };
    }
    if (manifest['@version'] !== ACTION_RISK_MANIFEST_VERSION) {
        errors.push(`@version must be ${ACTION_RISK_MANIFEST_VERSION}`);
    }
    if (!Array.isArray(manifest.actions)) {
        errors.push('actions must be an array');
    }
    const actions = Array.isArray(manifest.actions) ? manifest.actions : [];
    const seen = new Set();
    for (const [i, action] of actions.entries()) {
        const p = `actions[${i}]`;
        if (!isObject(action)) {
            errors.push(`${p} must be an object`);
            continue;
        }
        if (!action.id || typeof action.id !== 'string')
            errors.push(`${p}.id must be a string`);
        if (seen.has(action.id))
            errors.push(`${p}.id must be unique`);
        seen.add(action.id);
        if (!isObject(action.match)) {
            errors.push(`${p}.match must be an object`);
        }
        else {
            const supportedFields = LEGACY_MANIFEST_MATCH_FIELDS.filter((key) => Object.prototype.hasOwnProperty.call(action.match, key));
            if (supportedFields.length === 0) {
                errors.push(`${p}.match must include at least one supported selector field (protocol, tool, method, or path)`);
            }
            for (const key of supportedFields) {
                if (typeof action.match[key] !== 'string' || action.match[key].length === 0) {
                    errors.push(`${p}.match.${key} must be a non-empty string`);
                }
            }
        }
        if (typeof action.receipt_required !== 'boolean')
            errors.push(`${p}.receipt_required must be boolean`);
        if (action.action_type !== undefined
            && (typeof action.action_type !== 'string' || action.action_type.length === 0)) {
            errors.push(`${p}.action_type must be a non-empty string when present`);
        }
        if (action.receipt_required
            && (typeof action.action_type !== 'string' || action.action_type.length === 0)) {
            errors.push(`${p}.action_type is required when receipt_required is true`);
        }
        if (action.receipt_required && !['medium', 'high', 'critical'].includes(action.risk)) {
            errors.push(`${p}.risk must be medium, high, or critical when receipt_required is true`);
        }
        if (action.receipt_required && !action.assurance_class) {
            // Omitting the tier on a guarded action would silently downgrade it to the
            // weakest 'software' tier at enforcement time, letting a critical action
            // accept a bare machine-signed receipt with no human signoff. Require it.
            errors.push(`${p}.assurance_class is required when receipt_required is true (software, class_a, or quorum)`);
        }
        if (action.assurance_class && !['software', 'class_a', 'quorum'].includes(action.assurance_class)) {
            errors.push(`${p}.assurance_class must be software, class_a, or quorum`);
        }
        if (action.receipt_required) {
            // AUTHOR-TIME EXECUTION-BINDING FLOOR. Without required_fields the gate
            // binds a receipt to the action TYPE only: a signed "$1.00 to acct_OK"
            // receipt authorizes "$999,999.99 to acct_ATTACKER" under the same type,
            // because verifyExecutionBinding() returns ok when the field list is
            // empty. Name the material fields the executor must observe from the
            // system of record, the same way assurance_class is required above.
            const binding = action.execution_binding;
            const fields = isObject(binding) ? binding.required_fields : undefined;
            if (!isObject(binding) || !Array.isArray(fields) || fields.length === 0) {
                errors.push(`${p}.execution_binding.required_fields must be a non-empty array of material field names when receipt_required is true`);
            }
            else if (fields.some((field) => typeof field !== 'string' || field.length === 0)) {
                errors.push(`${p}.execution_binding.required_fields entries must be non-empty strings`);
            }
            else if (new Set(fields).size !== fields.length) {
                errors.push(`${p}.execution_binding.required_fields entries must be unique`);
            }
        }
        if (action.receipt_required && action.risk === 'critical' && action.assurance_class === 'software') {
            // A critical (typically irreversible) action must be bound to a human key,
            // not a bare software/machine key. Require at least class_a (a WebAuthn
            // human signature) so the weakest tier cannot satisfy the highest-
            // consequence action. This is the author-time key-class floor; the gate
            // separately fails closed on any receipt weaker than the declared tier.
            errors.push(`${p}.assurance_class must be class_a or quorum when risk is critical (software is not sufficient for a critical action)`);
        }
    }
    for (let left = 0; left < actions.length; left += 1) {
        for (let right = left + 1; right < actions.length; right += 1) {
            if (legacyManifestSelectorsOverlap(actions[left], actions[right])) {
                errors.push(`actions[${left}].match overlaps actions[${right}].match`);
            }
        }
    }
    return { ok: errors.length === 0, errors };
}
function hasOwnSelectorField(selector, key) {
    return selector !== null
        && typeof selector === 'object'
        && !Array.isArray(selector)
        && Object.prototype.hasOwnProperty.call(selector, key);
}
/**
 * Resolve every identity carried by a selector conjunctively. Independent
 * selector forms are redundant assertions about one action, never alternatives
 * where the first manifest entry wins. This makes a selector such as
 * `{ action_type: 'read.balance', tool: 'release_payment' }` an explicit
 * conflict instead of a pass-through downgrade.
 */
export function resolveActionRequirement(manifest, selector = {}) {
    const actions = Array.isArray(manifest?.actions) ? manifest.actions : [];
    if (!selector || typeof selector !== 'object' || Array.isArray(selector)) {
        return { status: 'none', action: null };
    }
    const candidateGroups = [];
    if (hasOwnSelectorField(selector, 'id')) {
        candidateGroups.push(actions.filter((entry) => entry?.id === selector.id));
    }
    if (hasOwnSelectorField(selector, 'action_type')) {
        candidateGroups.push(actions.filter((entry) => entry?.action_type === selector.action_type));
    }
    if (hasOwnSelectorField(selector, 'action')) {
        candidateGroups.push(actions.filter((entry) => entry?.action_type === selector.action));
    }
    // Each supplied transport field is independently load-bearing. Treating
    // `{ protocol, tool }` or `{ method, path }` as one OR-style hint would
    // recreate the same selector-confusion class inside a transport family.
    for (const key of ['protocol', 'tool', 'method', 'path']) {
        if (!hasOwnSelectorField(selector, key))
            continue;
        candidateGroups.push(actions.filter((entry) => (hasOwnSelectorField(entry?.match, key) && entry.match[key] === selector[key])));
    }
    if (candidateGroups.length === 0)
        return { status: 'none', action: null };
    const intersection = actions.filter((entry) => candidateGroups.every((group) => group.includes(entry)));
    if (intersection.length === 1)
        return { status: 'one', action: intersection[0] };
    const actionIds = [...new Set(candidateGroups.flat()
            .map((entry) => String(entry?.id || ''))
            .filter(Boolean))].sort();
    if (intersection.length > 1) {
        return { status: 'ambiguous', action: null, action_ids: actionIds };
    }
    if (candidateGroups.some((group) => group.length > 0)) {
        return { status: 'conflict', action: null, action_ids: actionIds };
    }
    return { status: 'none', action: null };
}
/**
 * Find the single manifest entry consistently named by an action selector.
 * Selectors may use { id }, { action_type } / { action }, or protocol fields
 * such as { protocol: 'mcp', tool: 'release_payment' }. When more than one
 * identity form is present they must all resolve to the same entry.
 */
export function findActionRequirement(manifest, selector = {}) {
    const resolved = resolveActionRequirement(manifest, selector);
    return resolved.status === 'one' ? resolved.action : null;
}
/**
 * Express/Connect middleware: demand a valid EMILIA receipt for the route.
 * Throws when it is built with an assurance level that is not exactly
 * `software`, `class_a` or `quorum`, or with an `audience` that names nobody. Give
 * every route an `action`: without one it accepts a receipt for any action. An
 * `action` function that returns no name refuses the request (`action_not_named`).
 * @param {object} opts verify options + { action?: string | (req)=>string, statusCode?: 402|428 }
 */
export function requireEmiliaReceipt(opts = {}) {
    requiredAssuranceClass(opts, 'requireEmiliaReceipt'); // a misspelled level stops the program here
    const audience = pinnedAudience(opts, 'requireEmiliaReceipt');
    return function emiliaReceiptGate(req, res, next) {
        const requiredTier = requiredAssuranceClass(opts, 'requireEmiliaReceipt');
        const action = typeof opts.action === 'function' ? opts.action(req) : opts.action;
        const status = opts.statusCode || opts.status || LEGACY_RECEIPT_REQUIRED_STATUS;
        const challengeOpts = { ...opts, action, status, assuranceClass: requiredTier };
        let doc = null;
        const hdr = req.headers?.['x-emilia-receipt'];
        if (hdr)
            doc = parseReceiptCarrier(hdr);
        if (!doc && req.body && req.body.emilia_receipt)
            doc = req.body.emilia_receipt;
        if (!doc) {
            res.setHeader(RECEIPT_REQUIRED_HEADER, receiptRequiredHeader(challengeOpts));
            if (status === LEGACY_RECEIPT_REQUIRED_STATUS) {
                res.setHeader('WWW-Authenticate', `EMILIA realm="agent-actions"${action ? `, action="${action}"` : ''}`);
            }
            return res.status(status).json(receiptChallenge(action, 'No EMILIA receipt presented.', challengeOpts));
        }
        // An `action` function that finds no name leaves nothing to compare the receipt
        // with. A receipt for any other action would then open this route.
        const unnamed = typeof opts.action === 'function' && (typeof action !== 'string' || action.trim() === '');
        const v = unnamed
            ? { ok: false, reason: 'action_not_named' }
            : verifyEmiliaReceipt(doc, {
                ...opts,
                action,
                audience,
                allowUnrecordedApproval: verifiesApproval(requiredTier) || opts.allowUnrecordedApproval,
                allowConsumedApproval: false, // a route runs something: a used approval never opens it
            });
        if (!v.ok) {
            res.setHeader(RECEIPT_REQUIRED_HEADER, receiptRequiredHeader(challengeOpts));
            if (status === LEGACY_RECEIPT_REQUIRED_STATUS) {
                res.setHeader('WWW-Authenticate', `EMILIA realm="agent-actions"${action ? `, action="${action}"` : ''}`);
            }
            return res.status(status).json({ ...receiptChallenge(action, `Receipt rejected: ${v.reason}.`, challengeOpts), rejected: v });
        }
        if (requiredTier !== undefined) {
            const tier = evaluateReceiptAssurance(doc, requiredTier, opts);
            if (!tier.ok) {
                res.setHeader(RECEIPT_REQUIRED_HEADER, receiptRequiredHeader(challengeOpts));
                if (status === LEGACY_RECEIPT_REQUIRED_STATUS) {
                    res.setHeader('WWW-Authenticate', `EMILIA realm="agent-actions"${action ? `, action="${action}"` : ''}`);
                }
                return res.status(status).json({
                    ...receiptChallenge(action, `Receipt rejected: ${tier.reason}.`, challengeOpts),
                    rejected: { ok: false, reason: tier.reason, have_tier: tier.have, need_tier: tier.need },
                });
            }
        }
        req.emiliaReceipt = v;
        return next();
    };
}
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
export async function receiptRequiredConformance({ dispatch, tool, args = {}, action, issueReceipt, manifest }) {
    const checks = {};
    const detail = {};
    const RR = RECEIPT_REQUIRED_STATUS;
    if (manifest !== undefined) {
        const m = validateActionRiskManifest(manifest);
        checks.manifest_valid = m.ok;
        if (!m.ok)
            detail.manifest_errors = m.errors;
    }
    // 1. missing receipt -> a Receipt Required challenge (428, or legacy 402)
    const r1 = await dispatch(tool, args, null);
    checks.challenge_on_missing = (r1.status === RR || r1.status === LEGACY_RECEIPT_REQUIRED_STATUS) && !!r1.body?.required;
    detail.missing_status = r1.status;
    // 2. valid, action-bound receipt -> the action runs
    const good = await issueReceipt(action);
    const r2 = await dispatch(tool, args, good);
    checks.runs_on_valid = r2.status === 200;
    detail.valid_status = r2.status;
    // 3. the SAME receipt again -> refused (one-time consumption)
    const r3 = await dispatch(tool, args, good);
    checks.replay_refused = r3.status !== 200;
    detail.replay_status = r3.status;
    // 4. a forged receipt (a signed field altered) -> refused
    const forged = await issueReceipt(action);
    if (forged?.payload?.claim)
        forged.payload.claim.action_type = `${action}.tampered`;
    const r4 = await dispatch(tool, args, forged);
    checks.forged_refused = r4.status !== 200;
    detail.forged_status = r4.status;
    const passed = Object.values(checks).every(Boolean);
    return { level: passed ? 'RR-1' : 'none', passed, checks, detail };
}
const requireReceiptExports = {
    verifyEmiliaReceipt,
    requireEmiliaReceipt,
    receiptChallenge,
    receiptRequiredHeader,
    validateActionRiskManifest,
    findActionRequirement,
    resolveActionRequirement,
    receiptRequiredConformance,
    bindExecutorAction,
    bindToolAction,
    stripReceiptControlFields,
    snapshotToolArguments,
};
export default requireReceiptExports;
// Canonical hardened gate: target binding + consume-after-success + sanitized
// rejections, in one reviewed place. Prefer this over hand-rolling a guard.
export { makeReceiptGate } from './gate.js';
export { canonicalizeFiniteJson, canonicalizeStrictJson, isStrictCanonicalJson, strictJsonGate, } from './strict-json.js';
// EP-RECEIPT-JWS-PROFILE-v1: serialize/verify an EP receipt as a standard
// compact JWS (RFC 7515, EdDSA per RFC 8037) so any JOSE verifier can consume
// it. Parallel envelope over the SAME JCS canonical payload — not a replacement
// for the native EP-RECEIPT-v1 signature.
export { serializeReceiptJws, verifyReceiptJws, deriveKid, JWS_PROFILE_VERSION, JWS_ALG, JWS_TYP, } from './jws.js';
//# sourceMappingURL=index.js.map