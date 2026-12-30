// Generated from chain.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA Protocol — Chained Provenance Receipt (EP-PROVENANCE-CHAIN-v1)
 *
 * @license Apache-2.0
 *
 * REFERENCE IMPLEMENTATION of an ADDITIVE COMPOSITE over EP-RECEIPT-v1.
 * Spec: docs/EP-PROVENANCE-RECEIPT-SPEC.md. EXPERIMENTAL — governed by an
 * Extension PIP; not a production or customer claim; reports no metrics.
 *
 * This module BUNDLES existing artifacts and verifies the bundle by
 * COMPOSITION — it calls the FROZEN EP-RECEIPT-v1 verifier (verifyTrustReceipt,
 * I-D §6.3) verbatim on each embedded receipt and adds NO new trust:
 *
 *   root human signoff (EP-RECEIPT-v1)
 *     -> ordered delegation chain (DRP refs; each scope-contained in its parent)
 *       -> per-action approval (EP-RECEIPT-v1)
 *         -> execution reference (hash-bound to the approved action)
 *   (+ optional scoped agent_identity CLAIM, + optional named-owner liability)
 *
 * The EP Core (PIP-001) is frozen: this file does NOT modify the
 * EP-RECEIPT-v1 wire format, canonicalization, or signature. It imports the
 * existing verifier/issuer; it re-implements nothing cryptographic.
 *
 * FAIL CLOSED: any broken signature, scope-containment violation, tampered
 * leaf, missing per-action approval for an irreversible action, or a chain
 * that does not terminate in a root human signoff ⇒ { valid: false }.
 *
 * @license Apache-2.0
 */
import crypto from 'node:crypto';
// Compose the FROZEN v1 verifier and the v1 issuer's canonicalizer. These are
// the single source of cryptographic truth; this module adds no new trust.
// Imported by relative path to the in-repo package source — the same
// convention lib/trust-receipt/issuer.js uses for '../../packages/issue/index.js'
// — so this file uses the identical bytes as the published @emilia-protocol/*
// packages by construction.
import { verifyTrustReceipt } from '../../packages/verify/index.js';
import { parseInstant } from '../../packages/verify/instant.js';
import { isApprovalContext } from '../../packages/verify/quorum.js';
import { canonicalize } from '../../packages/issue/index.js';
import { canonicalizeStrictJson } from '../../packages/verify/strict-json.js';
// The EP-PROVENANCE-CHAIN-v2 hybrid verifier and its delegation-proof bytes
// helper are COMPOSED from packages/verify (never copied), matching the
// EP-REVOCATION-v2 twin discipline (lib/revocation/revocation.ts): one
// verification body in the repository, so this twin cannot drift from the
// published one on the hybrid path.
import { verifyProvenanceOfflineV2, delegationProofV2Bytes, PROVENANCE_V2_VERSION, PROVENANCE_V2_REQUIRED_ALGORITHMS, } from '../../packages/verify/provenance.js';
import { signAgileSet } from '../../packages/verify/pq-signature-agility.js';
export const PROVENANCE_VERSION = 'EP-PROVENANCE-CHAIN-v1';
// Default human signoff classes: Class A == WebAuthn user-verified (a human
// with biometric/PIN). Fail-closed default; relax only for tests.
const DEFAULT_HUMAN_KEY_CLASSES = ['A'];
// ── small helpers ─────────────────────────────────────────────────────────
function hexOf(h) {
    const value = typeof h === 'string' ? h.replace(/^sha256:/, '').toLowerCase() : '';
    return /^[0-9a-f]{64}$/.test(value) ? value : '';
}
/**
 * The signoffs of a receipt that approve, each with the context it signed. A
 * receipt can verify while it carries a signed denial beside enough approvals,
 * or a context nobody signed. Neither one authorizes anything here.
 */
function receiptApprovals(receipt) {
    const contexts = new Map();
    for (const context of Array.isArray(receipt?.contexts) ? receipt.contexts : []) {
        if (!isApprovalContext(context))
            continue;
        contexts.set(crypto.createHash('sha256').update(canonicalize(context), 'utf8').digest('hex'), context);
    }
    const signoffs = Array.isArray(receipt?.signoffs) ? receipt.signoffs : [];
    return signoffs.flatMap((signoff) => {
        const context = contexts.get(hexOf(signoff?.context_hash));
        return context ? [{ signoff, context }] : [];
    });
}
/** Whether a person approved: a signoff of a human key class over an approving context. */
function hasHumanSignoff(receipt, humanClasses) {
    const set = new Set(humanClasses);
    return receiptApprovals(receipt).some(({ signoff }) => set.has(signoff.key_class));
}
/** The people who approved the receipt's action, by identity and by key id. */
function receiptApprovers(receipt) {
    const ids = new Set();
    for (const { signoff, context } of receiptApprovals(receipt)) {
        if (context.approver)
            ids.add(context.approver);
        if (signoff.approver_key_id)
            ids.add(signoff.approver_key_id);
    }
    return ids;
}
/** action_type the execution actually ran, read from the per-action approval. */
function executedActionType(doc) {
    return doc?.action_approval?.receipt?.action?.action_type ?? null;
}
/** Latest expiry among the approvals, as signed: the root's own time limit for the chain. */
function latestApprovalExpiry(receipt) {
    let latest;
    for (const { context } of receiptApprovals(receipt)) {
        const t = parseInstant(context.expires_at);
        if (!Number.isNaN(t) && !(t <= parseInstant(latest)))
            latest = context.expires_at;
    }
    return latest;
}
/** committed_at of a receipt's consumption record (ms epoch, or null). */
function committedAtMs(receipt) {
    const t = parseInstant(receipt?.consumption?.committed_at);
    return Number.isNaN(t) ? null : t;
}
const WELL_FORMED_ACTION_TYPE = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/;
function isWellFormedActionType(s) {
    return typeof s === 'string' && WELL_FORMED_ACTION_TYPE.test(s);
}
function isWellFormedScopeToken(s) {
    if (s === '*')
        return true;
    if (typeof s !== 'string')
        return false;
    return s.endsWith('.*')
        ? isWellFormedActionType(s.slice(0, -2))
        : isWellFormedActionType(s);
}
// Presenter values go into messages. Their own toString is never called, and a
// message quotes a bounded part of each.
const MAX_REPORTED_SCOPE_VIOLATIONS = 5;
const MAX_QUOTED_CHARS = 200;
/** A value from the document as text for a message: a string as it is, anything else as JSON. */
function quote(value) {
    let text;
    try {
        text = typeof value === 'string' ? value : String(JSON.stringify(value));
    }
    catch {
        text = typeof value;
    }
    // The cut never leaves half of a surrogate pair behind.
    return text.length > MAX_QUOTED_CHARS
        ? `${text.slice(0, MAX_QUOTED_CHARS).replace(/[\uD800-\uDBFF]$/, '')}…`
        : text;
}
function quoteList(list) {
    return `[${quote(Array.isArray(list) ? list.slice(0, MAX_QUOTED_CHARS).map(quote).join(', ') : '')}]`;
}
const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
/**
 * The delegation links in the order they name, or null when the chain is not a
 * list of objects whose sequence is a number or missing.
 */
function delegationLinks(presented) {
    if (presented === undefined || presented === null)
        return [];
    const isLink = (link) => isRecord(link) && typeof (link.sequence ?? 0) === 'number';
    return Array.isArray(presented) && presented.every(isLink)
        ? [...presented].sort((a, b) => (a.sequence ?? 0) - (b.sequence ?? 0))
        : null;
}
/** A value cap: a number, or a plain decimal number as text. Anything else is NaN. */
const capOf = (value) => (typeof value === 'number' || (typeof value === 'string' && /^-?\d+(?:\.\d+)?$/.test(value)) ? Number(value) : NaN);
function indexScope(scope) {
    const tokens = new Set();
    const lengths = new Set();
    for (const grant of Array.isArray(scope) ? scope : []) {
        if (!isWellFormedScopeToken(grant))
            continue;
        tokens.add(grant);
        if (grant.endsWith('.*'))
            lengths.add(grant.length - 2);
    }
    return { tokens, globPrefixLengths: [...lengths] };
}
/**
 * One action-type token is permitted by a scope. Supports exact match, '*'
 * (any), and 'prefix.*' globs (e.g. 'payment.*' permits 'payment.release').
 * Malformed action types (empty, leading, trailing or double-dot segments) are
 * refused before any prefix match, so "a..b" cannot pass as part of "a.*".
 */
function scopePermits({ tokens, globPrefixLengths }, actionType) {
    if (!isWellFormedActionType(actionType))
        return false;
    if (tokens.has('*') || tokens.has(actionType))
        return true;
    return globPrefixLengths.some((length) => (length === actionType.length || actionType[length] === '.')
        && tokens.has(`${actionType.slice(0, length)}.*`));
}
function scopeViolations(parentScope, childScope) {
    if (childScope === undefined || childScope === null)
        return [];
    if (!Array.isArray(childScope))
        return ['child scope is not a list of tokens'];
    const parent = indexScope(parentScope);
    const quoted = quoteList(parentScope);
    const violations = [];
    for (const token of childScope) {
        if (!isWellFormedScopeToken(token)) {
            violations.push(`child scope token "${quote(token)}" is malformed`);
            continue;
        }
        // a child glob is contained iff its prefix is permitted by the parent
        const contained = token === '*'
            ? parent.tokens.has('*')
            : scopePermits(parent, token.endsWith('.*') ? token.slice(0, -2) : token);
        if (!contained)
            violations.push(`child scope "${quote(token)}" exceeds parent scope ${quoted}`);
    }
    const unreported = violations.length - MAX_REPORTED_SCOPE_VIOLATIONS;
    return unreported > 0
        ? [...violations.slice(0, MAX_REPORTED_SCOPE_VIOLATIONS), `${unreported} more child scope tokens are not contained`]
        : violations;
}
/**
 * Parent-scope-containment for one hop (DelegateCannotExceedPrincipal, I-D §8):
 *   - every child action token is permitted by the parent scope;
 *   - child value cap <= parent value cap (null child inherits parent cap);
 *   - child expiry <= parent expiry.
 * Returns a list of human-readable violations (empty == contained).
 */
function scopeContainmentViolations(parent, child) {
    // 1. action-type containment
    const violations = scopeViolations(parent.scope, child.scope);
    // 2. value containment. A cap that is there but cannot be read is a violation,
    //    also below a parent without one: it must never turn into "no cap".
    const parentCap = parent.max_value_usd;
    const parentCapNumber = capOf(parentCap);
    const childCap = child.max_value_usd;
    if (childCap !== null && childCap !== undefined) {
        const childCapNumber = capOf(childCap);
        if (!Number.isFinite(childCapNumber)) {
            violations.push(`child max_value_usd ${quote(childCap)} is not a valid cap within parent cap ${quote(parentCap)}`);
        }
        else if (parentCap !== null && parentCap !== undefined
            && Number.isFinite(parentCapNumber) && childCapNumber > parentCapNumber) {
            violations.push(`child max_value_usd ${quote(childCap)} exceeds parent cap ${quote(parentCap)}; child is not a valid cap within parent cap`);
        }
    }
    // 3. temporal containment
    const pExp = parseInstant(parent.expires_at);
    const cExp = parseInstant(child.expires_at);
    if (!Number.isNaN(pExp) && !Number.isNaN(cExp) && cExp > pExp) {
        violations.push(`child expires_at ${quote(child.expires_at)} is after parent expires_at ${quote(parent.expires_at)}`);
    }
    return violations;
}
/**
 * Verify a detached signature attestation (delegation proof, agent identity,
 * liability). Returns true/false; never throws. This is the ONLY signature
 * primitive added here, and it grants NO trust by itself — callers treat its
 * result as evidence and gate accordingly.
 */
function verifyDetachedSignature(att) {
    try {
        if (![att?.signed_payload_b64u, att?.signature_b64u, att?.public_key]
            .every((field) => typeof field === 'string' && field.length > 0))
            return false;
        if (att.algorithm && att.algorithm !== 'Ed25519')
            return false;
        const key = crypto.createPublicKey({
            key: Buffer.from(att.public_key, 'base64url'),
            format: 'der',
            type: 'spki',
        });
        return crypto.verify(null, Buffer.from(att.signed_payload_b64u, 'base64url'), key, Buffer.from(att.signature_b64u, 'base64url'));
    }
    catch {
        return false;
    }
}
// The delegation fields whose CANONICAL bytes the proof signature MUST cover.
// Mirrors lib/delegation.js's record shape. The verifier independently
// recomputes these bytes — a producer cannot claim a proof over one set of
// fields while presenting a widened/tampered set (DelegationFieldsAreSigned).
const DELEGATION_PROOF_FIELDS = [
    'delegation_id', 'delegator', 'delegatee', 'scope', 'max_value_usd', 'expires_at', 'constraints',
];
/** Canonical bytes the delegation proof signature is bound to (the link's own fields). */
function delegationProofBytes(link) {
    const subset = {};
    for (const f of DELEGATION_PROOF_FIELDS)
        subset[f] = link[f] ?? null;
    return Buffer.from(canonicalize(subset), 'utf8');
}
/**
 * Convert an action_type token into the scope grant the root receipt actually
 * authorized. A root that signed off on action_type "payment.release" authorizes
 * exactly "payment.release" (NOT '*'). The root scope is DERIVED, never assumed.
 */
function rootAuthorizedScope(rootReceipt) {
    const at = rootReceipt?.action?.action_type;
    return typeof at === 'string' && at.length > 0 ? [at] : [];
}
/**
 * Monotonic constraint narrowing (AgentROA "tighten-only" algebra): a child
 * delegation may add constraints but never RELAX one its parent set. Numeric
 * ceilings may only decrease, array allow-lists may only shrink (subset), other
 * types must be unchanged, and a parent's constraint key may not be dropped.
 */
function constraintsMonotonic(parentC, childC) {
    if (!parentC || (typeof parentC === 'object' && Object.keys(parentC).length === 0))
        return true;
    // Without named keys there is nothing to compare one by one: the child repeats
    // the parent's constraints unchanged.
    if (!isRecord(parentC) || !isRecord(childC))
        return canonicalize(parentC) === canonicalize(childC ?? null);
    for (const k of Object.keys(parentC)) {
        if (!Object.hasOwn(childC, k))
            return false;
        const pv = parentC[k];
        const cv = childC[k];
        if (typeof pv === 'number' && typeof cv === 'number') {
            if (cv > pv)
                return false;
        }
        else if (Array.isArray(pv) && Array.isArray(cv)) {
            const pset = new Set(pv.map((x) => canonicalize(x)));
            if (!cv.every((x) => pset.has(canonicalize(x))))
                return false;
        }
        else if (canonicalize(pv) !== canonicalize(cv)) {
            return false;
        }
    }
    return true;
}
// ── assembly ────────────────────────────────────────────────────────────────
/**
 * Assemble a Chained Provenance Receipt from already-issued v1 receipts and
 * DRP delegation references. This is pure data composition — it mints no keys,
 * signs no receipts, and adds no trust. The receipts must have been issued
 * elsewhere (e.g. packages/issue assembleAuthorizationReceipt).
 */
export function assembleProvenance({ rootSignoff, delegationChain = [], actionApproval = undefined, execution, agentIdentity = undefined, liability = undefined, metadata = undefined, }) {
    if (!rootSignoff?.receipt || !rootSignoff?.verification) {
        throw new Error('assembleProvenance requires rootSignoff.{receipt,verification}');
    }
    if (!execution?.action_hash || typeof execution.irreversible !== 'boolean') {
        throw new Error('assembleProvenance requires execution.{action_hash,irreversible}');
    }
    if (execution.irreversible && !actionApproval?.receipt) {
        throw new Error('assembleProvenance: an irreversible execution requires actionApproval.receipt (fail-closed)');
    }
    // Stamp/normalize sequence numbers in chain order so the chain is ordered.
    const chain = delegationChain.map((link, i) => ({
        sequence: link.sequence ?? i,
        ...link,
    }));
    const doc = {
        '@version': PROVENANCE_VERSION,
        root_signoff: {
            receipt: rootSignoff.receipt,
            verification: rootSignoff.verification,
            human_key_classes: rootSignoff.human_key_classes || DEFAULT_HUMAN_KEY_CLASSES,
        },
        delegation_chain: chain,
        execution,
    };
    if (actionApproval?.receipt) {
        doc.action_approval = {
            receipt: actionApproval.receipt,
            verification: actionApproval.verification,
        };
    }
    if (agentIdentity)
        doc.agent_identity = agentIdentity;
    if (liability)
        doc.liability = liability;
    doc.provenance_metadata = {
        chain_depth: chain.length,
        assembled_at: new Date().toISOString(),
        note: 'Composition of existing EP-RECEIPT-v1 receipts + DRP delegation references. No new trust.',
        ...(metadata || {}),
    };
    return doc;
}
// ── verification ──────────────────────────────────────────────────────────
/**
 * Verify a Chained Provenance Receipt fully offline. FAIL CLOSED.
 *
 * Composes the FROZEN v1 verifier (verifyTrustReceipt) on each embedded
 * receipt and layers chain/containment checks on top. Adds NO new trust: the
 * cryptographic verdict on each receipt is exactly verifyTrustReceipt()'s.
 *
 * Rejects the bundle (valid:false) on ANY of:
 *   - root receipt fails v1 verification;
 *   - root receipt carries no human signoff;
 *   - execution is irreversible but there is no valid per-action approval
 *     (or the approval carries no human signoff);
 *   - per-action approval receipt fails v1 verification;
 *   - execution.action_hash != action_approval.receipt.action_hash;
 *   - delegation chain head does not bind to a root approver;
 *   - any delegation is expired, unsigned (default), or signature-invalid;
 *   - any scope-containment violation along the chain;
 *   - the leaf delegation does not permit the executed action type.
 *
 * Optional agent_identity / liability blocks are ADVISORY: verified-if-signed
 * and reported, never able to make an otherwise-invalid bundle valid.
 */
export function verifyProvenanceOffline(doc, opts = {}) {
    opts = opts && typeof opts === 'object' ? opts : {};
    const humanKeyClasses = opts.humanKeyClasses || DEFAULT_HUMAN_KEY_CLASSES;
    const allowUnsignedDelegations = opts.allowUnsignedDelegations === true;
    const now = opts.now === undefined ? Date.now() : opts.now;
    const requireActionApprovalAlways = opts.requireActionApprovalAlways === true;
    const checks = {
        version: false,
        root_receipt_valid: false,
        root_human_signoff: false,
        per_action_required: true,
        action_receipt_valid: true,
        action_human_signoff: true,
        execution_binding: true,
        chain_anchored: true,
        chain_links_bound: true,
        delegations_signed: true,
        proof_key_bound: true,
        delegations_not_expired: true,
        scope_containment: true,
        constraints_monotonic: true,
        leaf_permits_action: true,
        temporal_containment: true,
    };
    const errors = [];
    const links = [];
    const fail = (key, msg) => { checks[key] = false; errors.push(msg); };
    const validVerificationProfile = (profile) => (profile
        && typeof profile === 'object'
        && profile.approver_keys
        && typeof profile.approver_keys === 'object'
        && typeof profile.log_public_key === 'string'
        && profile.log_public_key.length > 0
        && typeof profile.rp_id === 'string'
        && profile.rp_id.length > 0
        && Array.isArray(profile.allowed_origins)
        && profile.allowed_origins.length > 0
        && profile.allowed_origins.every((origin) => typeof origin === 'string' && origin.length > 0));
    if (!Number.isFinite(now)) {
        fail('delegations_not_expired', 'verification reference time must be finite');
        return { valid: false, checks, errors, links, agent_identity: null, liability: null };
    }
    if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) {
        errors.push(`unsupported version: ${quote(doc?.['@version'])}`);
        return { valid: false, checks, errors, links, agent_identity: null, liability: null };
    }
    try {
        canonicalizeStrictJson(doc, { maxDepth: 64, maxNodes: 100_000, maxStringBytes: 4_194_304 });
    }
    catch {
        fail('chain_links_bound', 'provenance document is outside the bounded canonical JSON domain');
        return { valid: false, checks, errors, links, agent_identity: null, liability: null };
    }
    // ── 0. version ───────────────────────────────────────────────────────────
    if (doc?.['@version'] !== PROVENANCE_VERSION) {
        errors.push(`unsupported version: ${quote(doc?.['@version'])}`);
        return { valid: false, checks, errors, links, agent_identity: null, liability: null };
    }
    checks.version = true;
    // ── 1. root human signoff (the required termination) ─────────────────────
    const root = doc.root_signoff;
    const rootVerification = opts.rootVerification || opts.root_verification;
    if (!root?.receipt) {
        fail('root_receipt_valid', 'missing root_signoff.receipt');
    }
    else if (!validVerificationProfile(rootVerification)) {
        fail('root_receipt_valid', 'relying-party root verification profile is required');
    }
    else {
        const r0 = verifyTrustReceipt(root.receipt, {
            approverKeys: rootVerification.approver_keys,
            logPublicKey: rootVerification.log_public_key,
            rpId: rootVerification.rp_id,
            allowedOrigins: rootVerification.allowed_origins,
        });
        checks.root_receipt_valid = r0.valid;
        if (!r0.valid)
            errors.push(`root receipt failed v1 verification: ${(r0.errors || []).map(quote).join('; ')}`);
        checks.root_human_signoff = hasHumanSignoff(root.receipt, humanKeyClasses);
        if (!checks.root_human_signoff) {
            errors.push(`root receipt carries no human signoff (need key_class in ${quoteList(humanKeyClasses)})`);
        }
    }
    // ── 2. per-action approval (required by default; fail-closed) ────────────
    const exec = doc.execution || {};
    let reversibilityAsserted = false;
    if (typeof opts.reversibilityAsserted === 'function') {
        try {
            reversibilityAsserted = opts.reversibilityAsserted(exec) === true;
        }
        catch {
            // Predicate failure cannot remove the per-action approval requirement.
            reversibilityAsserted = false;
        }
    }
    const needApproval = requireActionApprovalAlways || !reversibilityAsserted;
    const approval = doc.action_approval;
    const actionVerification = opts.actionVerification || opts.action_verification;
    if (needApproval && !approval?.receipt) {
        fail('per_action_required', 'execution is irreversible (or approval is always required) but no action_approval is present');
    }
    if (approval?.receipt) {
        if (!validVerificationProfile(actionVerification)) {
            fail('action_receipt_valid', 'relying-party action verification profile is required');
        }
        else {
            const ra = verifyTrustReceipt(approval.receipt, {
                approverKeys: actionVerification.approver_keys,
                logPublicKey: actionVerification.log_public_key,
                rpId: actionVerification.rp_id,
                allowedOrigins: actionVerification.allowed_origins,
            });
            checks.action_receipt_valid = ra.valid;
            if (!ra.valid)
                errors.push(`action_approval receipt failed v1 verification: ${(ra.errors || []).map(quote).join('; ')}`);
        }
        if (exec.irreversible === true) {
            checks.action_human_signoff = hasHumanSignoff(approval.receipt, humanKeyClasses);
            if (!checks.action_human_signoff) {
                errors.push('action_approval for an irreversible action carries no human signoff');
            }
        }
        const executionHash = hexOf(exec.action_hash);
        const approvalHash = hexOf(approval.receipt.action_hash);
        checks.execution_binding = executionHash !== ''
            && approvalHash !== ''
            && executionHash === approvalHash;
        if (!checks.execution_binding) {
            errors.push('execution.action_hash does not match action_approval.receipt.action_hash');
        }
    }
    // ── 3. ordered delegation chain + scope containment ──────────────────────
    const chain = delegationLinks(doc.delegation_chain);
    if (!chain) {
        fail('chain_links_bound', 'delegation_chain is not a list of delegation objects in numeric sequence');
        return { valid: false, checks, errors, links, agent_identity: null, liability: null };
    }
    const delegationKeys = opts.delegationKeys || {};
    const rootApprovers = doc.root_signoff?.receipt ? receiptApprovers(doc.root_signoff.receipt) : new Set();
    const rootScope = doc.root_signoff?.receipt ? rootAuthorizedScope(doc.root_signoff.receipt) : [];
    const rootAuthority = {
        scope: rootScope,
        max_value_usd: null,
        expires_at: latestApprovalExpiry(doc.root_signoff?.receipt),
        id: '(root human signoff)',
    };
    let parent = rootAuthority;
    if (chain.length > 0) {
        const head = chain[0];
        checks.chain_anchored = rootApprovers.has(head.delegator);
        if (!checks.chain_anchored) {
            errors.push(`delegation chain head delegator "${quote(head.delegator)}" does not name a root-receipt approver`);
        }
    }
    let prevDelegatee = null;
    for (const link of chain) {
        const linkReport = {
            sequence: link.sequence,
            delegation_id: link.delegation_id,
            ok: true,
            issues: [],
        };
        // Every link after the head continues from the one its predecessor names. A
        // predecessor that names nobody is continued by nobody.
        if (links.length > 0) {
            const named = typeof prevDelegatee === 'string' && prevDelegatee !== '';
            const boundByParentRef = link.parent_ref === prevDelegatee;
            const boundByDelegator = link.delegator === prevDelegatee;
            if (!named || !boundByParentRef || !boundByDelegator) {
                checks.chain_links_bound = false;
                linkReport.ok = false;
                linkReport.issues.push('inter_hop_link_broken');
                errors.push(`delegation ${quote(link.delegation_id)}: parent_ref "${quote(link.parent_ref)}" / delegator "${quote(link.delegator)}" `
                    + `does not bind to prior delegatee "${quote(prevDelegatee)}"`);
            }
        }
        const exp = parseInstant(link.expires_at);
        if (Number.isNaN(exp) || exp < now) {
            checks.delegations_not_expired = false;
            linkReport.ok = false;
            linkReport.issues.push('expired');
            errors.push(`delegation ${quote(link.delegation_id)} is expired`);
        }
        if (link.proof) {
            const sigOk = verifyDetachedSignature(link.proof);
            const boundBytes = delegationProofBytes(link);
            const bytesMatch = sigOk && Buffer.from(link.proof.signed_payload_b64u, 'base64url').equals(boundBytes);
            if (!sigOk || !bytesMatch) {
                checks.delegations_signed = false;
                linkReport.ok = false;
                linkReport.issues.push(sigOk ? 'proof_not_over_own_fields' : 'signature_invalid');
                errors.push(sigOk
                    ? `delegation ${quote(link.delegation_id)} proof does not sign the delegation's own canonical fields (tampered)`
                    : `delegation ${quote(link.delegation_id)} proof signature does not verify`);
            }
            const boundKey = typeof link.delegator === 'string' ? delegationKeys[link.delegator]?.public_key : undefined;
            if (!boundKey) {
                checks.proof_key_bound = false;
                linkReport.ok = false;
                linkReport.issues.push('no_pinned_delegator_key');
                errors.push(`delegation ${quote(link.delegation_id)}: no pinned key for delegator "${quote(link.delegator)}" (cannot bind proof)`);
            }
            else if (boundKey !== link.proof.public_key) {
                checks.proof_key_bound = false;
                linkReport.ok = false;
                linkReport.issues.push('proof_key_not_bound_to_delegator');
                errors.push(`delegation ${quote(link.delegation_id)}: proof public key is not the key bound to delegator "${quote(link.delegator)}"`);
            }
        }
        else if (!allowUnsignedDelegations) {
            checks.delegations_signed = false;
            linkReport.ok = false;
            linkReport.issues.push('unsigned');
            errors.push(`delegation ${quote(link.delegation_id)} has no verifiable proof (fail-closed)`);
        }
        const violations = scopeContainmentViolations(parent, link);
        if (violations.length > 0) {
            checks.scope_containment = false;
            linkReport.ok = false;
            linkReport.issues.push(...violations);
            for (const v of violations)
                errors.push(`delegation ${quote(link.delegation_id)}: ${v}`);
        }
        if (!constraintsMonotonic(parent.constraints, link.constraints)) {
            checks.constraints_monotonic = false;
            linkReport.ok = false;
            linkReport.issues.push('constraints_relaxed');
            errors.push(`delegation ${quote(link.delegation_id)}: constraints relax a parent restriction (not monotonic)`);
        }
        links.push(linkReport);
        let effectiveCap;
        if (link.max_value_usd === null || link.max_value_usd === undefined) {
            effectiveCap = parent.max_value_usd;
        }
        else if (parent.max_value_usd === null || parent.max_value_usd === undefined) {
            effectiveCap = link.max_value_usd;
        }
        else {
            effectiveCap = Math.min(capOf(link.max_value_usd), capOf(parent.max_value_usd));
        }
        parent = { ...link, max_value_usd: effectiveCap };
        prevDelegatee = link.delegatee;
    }
    const actionType = executedActionType(doc);
    if (!actionType) {
        checks.leaf_permits_action = false;
        errors.push('cannot determine executed action_type from action_approval (no per-action approval present)');
    }
    else if (!scopePermits(indexScope(parent.scope), actionType)) {
        checks.leaf_permits_action = false;
        const where = chain.length > 0 ? 'leaf delegation' : 'root authority';
        errors.push(`${where} scope ${quoteList(parent.scope)} does not permit executed action "${quote(actionType)}"`);
    }
    {
        const commit = approval?.receipt ? committedAtMs(approval.receipt) : null;
        const leafExp = parseInstant(parent.expires_at);
        if (commit !== null && !Number.isNaN(leafExp) && commit > leafExp) {
            checks.temporal_containment = false;
            errors.push('per-action approval committed_at is after the leaf delegation expires_at');
        }
    }
    // ── 4. optional advisory claims (reported, NOT trusted) ──────────────────
    let agentIdentity = null;
    if (doc.agent_identity) {
        agentIdentity = {
            agent_id: doc.agent_identity.agent_id ?? null,
            claimed_by: doc.agent_identity.claimed_by ?? null,
            claim_only: true,
            attestation_signature_valid: doc.agent_identity.attestation
                ? verifyDetachedSignature(doc.agent_identity.attestation)
                : null,
        };
        if (agentIdentity.attestation_signature_valid === false) {
            errors.push('advisory: agent_identity.attestation signature does not verify (not gating)');
        }
    }
    let liability = null;
    if (doc.liability) {
        liability = {
            owner: doc.liability.owner ?? null,
            owner_name: doc.liability.owner_name ?? null,
            evidence_only: true,
            attestation_signature_valid: doc.liability.attestation
                ? verifyDetachedSignature(doc.liability.attestation)
                : null,
        };
        if (liability.attestation_signature_valid === false) {
            errors.push('advisory: liability.attestation signature does not verify (not gating)');
        }
    }
    // ── verdict ──────────────────────────────────────────────────────────────
    const valid = Object.values(checks).every(Boolean);
    return { valid, checks, errors, links, agent_identity: agentIdentity, liability };
}
// ── EP-PROVENANCE-CHAIN-v2 (hybrid delegation-link proofs) ─────────────────
/**
 * Issuer-side counterpart to packages/verify/src/provenance.ts's
 * verifyDelegationProofSetV2: signs one delegation link's `proof_set` under
 * BOTH Ed25519 and ML-DSA-65 over the exact bytes the verifier independently
 * recomputes (delegationProofV2Bytes, imported above -- never reimplemented).
 * Throws on issuer-side misuse; never silently downgrades to one algorithm.
 */
export async function signDelegationLinkV2(link, signer) {
    if (!signer?.private_key || signer.private_key.type !== 'private'
        || signer.private_key.asymmetricKeyType !== 'ed25519') {
        throw new Error('signDelegationLinkV2: signer.private_key must be an Ed25519 private KeyObject');
    }
    if (!signer?.pq_private_key) {
        throw new Error('signDelegationLinkV2: signer.pq_private_key is required');
    }
    const bytes = delegationProofV2Bytes(link, PROVENANCE_V2_REQUIRED_ALGORITHMS);
    const signatures = await signAgileSet(new Uint8Array(bytes), [
        { alg: 'Ed25519', private_key: signer.private_key },
        { alg: 'ML-DSA-65', private_key: signer.pq_private_key },
    ]);
    return {
        ...link,
        proof_set: {
            required_algorithms: [...PROVENANCE_V2_REQUIRED_ALGORITHMS],
            signatures,
        },
    };
}
/**
 * Assemble an EP-PROVENANCE-CHAIN-v2 document. Identical composition to
 * assembleProvenance above (same rootSignoff/actionApproval/execution
 * validation; adds no new trust over the embedded EP-RECEIPT-v1 receipts),
 * stamped with the v2 version marker so a deployed v1 verifier refuses it
 * cleanly on the version marker rather than accepting it on the leg it
 * happens to understand. Delegation chain entries are expected to already
 * carry a `proof_set` (see signDelegationLinkV2) or be intentionally
 * unsigned for a caller that will pass allowUnsignedDelegations.
 */
export function assembleProvenanceV2({ rootSignoff, delegationChain = [], actionApproval = undefined, execution, agentIdentity = undefined, liability = undefined, metadata = undefined, }) {
    if (!rootSignoff?.receipt || !rootSignoff?.verification) {
        throw new Error('assembleProvenanceV2 requires rootSignoff.{receipt,verification}');
    }
    if (!execution?.action_hash || typeof execution.irreversible !== 'boolean') {
        throw new Error('assembleProvenanceV2 requires execution.{action_hash,irreversible}');
    }
    if (execution.irreversible && !actionApproval?.receipt) {
        throw new Error('assembleProvenanceV2: an irreversible execution requires actionApproval.receipt (fail-closed)');
    }
    const chain = delegationChain.map((link, i) => ({
        sequence: link.sequence ?? i,
        ...link,
    }));
    const doc = {
        '@version': PROVENANCE_V2_VERSION,
        root_signoff: {
            receipt: rootSignoff.receipt,
            verification: rootSignoff.verification,
            human_key_classes: rootSignoff.human_key_classes || DEFAULT_HUMAN_KEY_CLASSES,
        },
        delegation_chain: chain,
        execution,
    };
    if (actionApproval?.receipt) {
        doc.action_approval = {
            receipt: actionApproval.receipt,
            verification: actionApproval.verification,
        };
    }
    if (agentIdentity)
        doc.agent_identity = agentIdentity;
    if (liability)
        doc.liability = liability;
    doc.provenance_metadata = {
        chain_depth: chain.length,
        assembled_at: new Date().toISOString(),
        note: 'Hybrid (Ed25519 + ML-DSA-65) delegation-link proofs over EP-RECEIPT-v1 receipts. No new trust over the receipts themselves.',
        ...(metadata || {}),
    };
    return doc;
}
export { verifyProvenanceOfflineV2, PROVENANCE_V2_VERSION, PROVENANCE_V2_REQUIRED_ALGORITHMS };
const provenance = {
    assembleProvenance,
    verifyProvenanceOffline,
    PROVENANCE_VERSION,
    assembleProvenanceV2,
    signDelegationLinkV2,
    verifyProvenanceOfflineV2,
    PROVENANCE_V2_VERSION,
    PROVENANCE_V2_REQUIRED_ALGORITHMS,
};
export default provenance;
