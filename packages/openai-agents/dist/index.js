/**
 * @emilia-protocol/openai-agents — make an OpenAI agent's approval portable.
 * @license Apache-2.0
 *
 * The OpenAI Agents SDK already has a human-in-the-loop primitive: a tool marked
 * `needsApproval` pauses the run, and the pending approvals surface as
 * `RunToolApprovalItem`s in `result.interruptions`. You resolve each one with
 * `result.state.approve(item)` / `result.state.reject(item)` and re-run the agent
 * with the same state.
 *
 * That approval is a transient, in-process boolean. The moment the run resumes it
 * is gone — there is no portable evidence that a *named* human accountably
 * authorized *this exact* tool call, nothing an auditor (or an insurer, or a
 * counterparty) can verify later without trusting OpenAI, your app, or a mutable
 * log.
 *
 * This adapter closes that gap. It does NOT replace OpenAI's approval step — it
 * drives it. For each pending interruption it requires a valid EMILIA
 * authorization receipt (EP-RECEIPT-v1) cryptographically bound (via action_type)
 * to that exact tool call:
 *
 *   - no receipt for the interruption  -> state.reject(item)  (the tool stays blocked)
 *   - valid, action-bound receipt      -> state.approve(item) (the tool runs)
 *   - replayed receipt (already used)  -> state.reject(item)
 *   - tampered / invalid receipt       -> state.reject(item)
 *
 * Verification is offline Ed25519 over canonical JSON via
 * @emilia-protocol/require-receipt's verifyEmiliaReceipt. Zero network. The
 * decision is necessary-not-sufficient: it composes with — never substitutes for —
 * the resource owner's own checks.
 *
 * The adapter is unit-testable WITHOUT @openai/agents: it reads the documented
 * interruption shape and calls the documented state methods, both passed in.
 *
 * See: draft-schrock-ep-authorization-receipts, draft-schrock-ep-enforcement-point
 * (individual Internet-Drafts, not RFCs).
 */
// Declared dependency: @emilia-protocol/require-receipt (see package.json). In
// this monorepo there is no workspace symlink, so we import the sibling package
// by relative path — the same convention @emilia-protocol/gate uses. When this
// package is installed from npm, the published build resolves the bare
// "@emilia-protocol/require-receipt" specifier; both point at the same module.
// The canonical makeReceiptGate encodes verify + target binding + reserve→
// commit/release replay safety + sanitized {reason} rejections in one place.
import { makeReceiptGate } from '../../require-receipt/gate.js';
import { bindToolAction, pinnedAudience, requiredAssuranceClass, snapshotToolArguments } from '../../require-receipt/index.js';
import { strictJsonGate } from '../../require-receipt/strict-json.js';
/** Process-local atomic receipt states plus call-scoped replay keys. */
const receiptStates = new Map();
const consumed = new Set();
const sharedStore = {
    ownershipFenced: true,
    async reserve(id) {
        if (receiptStates.has(id))
            return false;
        receiptStates.set(id, 'reserved');
        return true;
    },
    async commit(id) {
        if (receiptStates.get(id) !== 'reserved')
            throw new Error('reservation_not_owned');
        receiptStates.set(id, 'committed');
        return true;
    },
    async release(id) {
        if (receiptStates.get(id) !== 'reserved')
            throw new Error('reservation_not_owned');
        receiptStates.delete(id);
        return true;
    },
};
/** Reset the consumed-receipt set. Test/ops helper — not a production control. */
export function _resetConsumed() {
    receiptStates.clear();
    consumed.clear();
}
/**
 * Read the tool name from an OpenAI Agents RunToolApprovalItem.
 * The SDK exposes `.name` on the item and also `.rawItem.name`.
 */
function interruptionToolName(interruption) {
    return (interruption?.name ??
        interruption?.rawItem?.name ??
        null);
}
/**
 * Read the tool-call arguments from an interruption.
 * The Agents SDK stores arguments as a JSON *string* on function_call rawItems
 * (`interruption.arguments` / `rawItem.arguments`). We parse when possible and
 * otherwise return the raw value so `actionFor` can decide.
 */
function interruptionArgs(interruption) {
    const raw = interruption?.arguments ??
        interruption?.rawItem?.arguments ??
        undefined;
    if (raw === undefined || raw === null)
        return {};
    if (typeof raw !== 'string') {
        return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : null;
    }
    if (Buffer.byteLength(raw, 'utf8') > 1024 * 1024 || !strictJsonGate(raw).ok)
        return null;
    try {
        const parsed = JSON.parse(raw);
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    }
    catch {
        return null;
    }
}
/** Stable id for a tool call: function_call uses callId; hosted tools use id. */
function interruptionCallId(interruption) {
    return (interruption?.rawItem?.callId ??
        interruption?.rawItem?.id ??
        interruption?.callId ??
        interruption?.id ??
        null);
}
function deriveAction(actionFor, toolName, args, callId) {
    if (toolName == null)
        return null;
    try {
        const materialArgs = snapshotToolArguments(args);
        const baseAction = actionFor
            ? actionFor(toolName, snapshotToolArguments(materialArgs))
            : `openai.tool.${toolName}`;
        if (typeof baseAction !== 'string' || baseAction.length === 0)
            return null;
        return bindToolAction(toolName, materialArgs, baseAction, callId);
    }
    catch {
        return null;
    }
}
function isApprovalInterruption(interruption) {
    // Faithful to the SDK: items are of type "tool_approval_item". Be lenient for
    // synthetic / minimal items in tests that still carry a tool name.
    if (!interruption || typeof interruption !== 'object')
        return false;
    if (interruption.type && interruption.type !== 'tool_approval_item')
        return false;
    return interruptionToolName(interruption) != null;
}
function matchesPendingOccurrence(interruption, pendingApproval) {
    if (!pendingApproval)
        return false;
    const toolName = interruptionToolName(interruption);
    const callId = interruptionCallId(interruption);
    const args = interruptionArgs(interruption);
    if (args === null || toolName !== pendingApproval.toolName || callId !== pendingApproval.callId) {
        return false;
    }
    try {
        return JSON.stringify(snapshotToolArguments(args)) === pendingApproval.argsJson;
    }
    catch {
        return false;
    }
}
/**
 * Build a receipt gate for OpenAI Agents human-in-the-loop tool approvals.
 *
 * @param {object} opts
 * @param {string[]} [opts.trustedKeys] base64url SPKI-DER issuer public keys you trust.
 * @param {string|string[]} [opts.audience] the value, or values, that name you in
 *   receipts. Needed when the issuer serves others with the same key, as the EMILIA
 *   hosted service does; only a receipt for you is approved. An empty value throws.
 * @param {boolean} [opts.allowInlineKey=false] also accept a receipt's own inline
 *   key (proves integrity, NOT trust — leave OFF in production).
 * @param {number} [opts.maxAgeSec=900] reject receipts older than this.
 * @param {'software'|'class_a'|'quorum'} [opts.assuranceClass='software'] level a
 *   receipt must prove. Any other spelling throws here, before a call can arrive.
 * @param {(toolName:string, args:any)=>string} [opts.actionFor] optional base
 *   action mapper. Complete arguments and the OpenAI callId are always hashed
 *   into the final action binding; omission defaults to openai.tool.<toolName>.
 * @param {{reserve:(id:string)=>Promise<boolean>|boolean,
 *   commit:(id:string)=>Promise<boolean>|boolean,
 *   release:(id:string)=>Promise<boolean>|boolean}} [opts.store]
 * @returns {{
 *   decide: (interruption:any, receipt:object|null|undefined) => Promise<{decision:'approve'|'reject', action:string|null, toolName:string|null, callId:string|null, reason:string, receipt_id?:string, subject?:string}>,
 *   resolve: (runResult:any, ctx?:{receipts?:object|Map|Array, state?:any}) => Promise<{approved:Array, rejected:Array, decisions:Array}>
 * }}
 */
export function requireReceiptForOpenAIAgent(opts = {}) {
    // Destructure and discard a caller-supplied blanket action. The action is
    // derived per interruption from the tool name, complete arguments, and
    // callId, so an untrusted string never reaches the gate.
    const { actionFor, store = sharedStore, action: _callerSuppliedActionIgnored, ...gateOptions } = opts;
    if (actionFor !== undefined && typeof actionFor !== 'function') {
        throw new TypeError('requireReceiptForOpenAIAgent: opts.actionFor must be a function when provided');
    }
    requiredAssuranceClass(gateOptions, 'requireReceiptForOpenAIAgent');
    pinnedAudience(gateOptions, 'requireReceiptForOpenAIAgent');
    // One canonical gate per bound action. The action_type IS the binding (the
    // verifier matches the receipt's claim.action_type to it), so callId is NOT
    // folded into the gate's action — doing so would break verification against a
    // receipt minted for the bare action. All gates share one consumed store so a
    // receipt is spent at most once across calls; the compound receipt_id#callId
    // key (below) is the belt-and-suspenders cross-call defense.
    const gates = new Map();
    const gateFor = (action) => {
        let gate = gates.get(action);
        if (!gate) {
            // gateOptions is spread FIRST: the derived exact action and the
            // consumption store are not caller-overridable.
            gate = makeReceiptGate({ ...gateOptions, action, store });
            gates.set(action, gate);
        }
        return gate;
    };
    // Track the reservation a decide() approval holds, so resolve() can commit it
    // (on a driven approve) or release it (rollback) — keyed by receipt_id.
    const pending = new Map();
    /**
     * Decide a single interruption against a single receipt.
     *
     * The decision NEVER carries the raw verifier output — only an allowlisted,
     * sanitized shape ({decision, action, toolName, callId, reason} plus, on the
     * approve path only, receipt_id + the accountable subject). A rejection never
     * leaks the signer, the verifier's `detail`, or any other library internals.
     *
     * Consume-on-approve: when `decide` returns an `approve`, it marks the
     * receipt_id consumed (replay defense) — and ONLY then. A reject (including a
     * replayed or invalid receipt) never consumes anything, so a blocked approval
     * stays retryable with a fresh, valid receipt. Replay is still checked here,
     * before any approval, so a receipt can satisfy at most one interruption.
     *
     * @param {any} interruption
     * @param {any} receipt
     * @param {{reserveOnly?: boolean}} [options]
     * @returns {Promise<{
     *   decision: 'approve'|'reject',
     *   action: string|null,
     *   toolName: string|null,
     *   callId: string|null,
     *   reason: string,
     *   receipt_id?: string,
     *   subject?: string
     * }>}
     */
    async function decide(interruption, receipt, { reserveOnly = false } = {}) {
        const toolName = interruptionToolName(interruption);
        const callId = interruptionCallId(interruption);
        const args = interruptionArgs(interruption);
        // Bind automatically to the complete arguments and OpenAI call identity.
        // An integrator-supplied mapper selects only the semantic base action; it
        // cannot accidentally omit the executor payload or sibling-call identity.
        const action = args === null ? null : deriveAction(actionFor, toolName, args, callId);
        const base = { action, toolName, callId };
        if (!isApprovalInterruption(interruption)) {
            return { decision: 'reject', ...base, reason: 'not_a_tool_approval_interruption' };
        }
        if (args === null) {
            return { decision: 'reject', ...base, reason: 'tool_arguments_invalid' };
        }
        if (!action) {
            return { decision: 'reject', ...base, reason: 'action_binding_invalid' };
        }
        if (!receipt) {
            return { decision: 'reject', ...base, reason: 'no_receipt_for_interruption' };
        }
        // The action_type is the binding — the gate verifies the receipt against it.
        // callId is NOT passed as a target (that would change the verified binding);
        // it is only used for the compound cross-call replay key below.
        const gate = gateFor(action);
        // Belt-and-suspenders cross-call defense: refuse if the SAME receipt was
        // already used for a DIFFERENT call. We can only check this once we know the
        // receipt_id, so peek at it from the receipt before the gate runs.
        const receiptId = receipt?.payload?.receipt_id;
        const callKey = receiptId && callId != null ? `${receiptId}#${callId}` : null;
        // gate.check verifies (sanitized reason), enforces action binding + trust,
        // and reserves the receipt (one-time consumption / replay safety).
        const c = await gate.check(receipt);
        if (!c.ok) {
            // Map the gate's sanitized refusal to this adapter's decision vocabulary.
            // The gate uses `replay_refused`; this API has long exposed `receipt_replayed`.
            const reason = c.body?.rejected?.reason || 'invalid_receipt';
            if (reason === 'replay_refused') {
                return { decision: 'reject', ...base, reason: 'receipt_replayed', receipt_id: receiptId };
            }
            return { decision: 'reject', ...base, reason };
        }
        // The gate cleared verify + bare-receipt_id replay. Now apply the compound
        // call-scoped guard: if this exact receipt already drove a DIFFERENT call,
        // refuse and release the reservation the gate just took.
        if (callKey && consumed.has(callKey)) {
            await gate.release(c.receiptId);
            return { decision: 'reject', ...base, reason: 'receipt_replayed', receipt_id: c.receiptId };
        }
        if (reserveOnly) {
            pending.set(c.receiptId, {
                gate,
                callKey,
                toolName,
                callId,
                argsJson: JSON.stringify(snapshotToolArguments(args)),
            });
        }
        else {
            try {
                // A direct approval decision can drive external action immediately, so
                // spend the receipt before returning approve.
                await gate.commit(c.receiptId);
                if (callKey)
                    consumed.add(callKey);
            }
            catch {
                return { decision: 'reject', ...base, reason: 'consumption_commit_failed', receipt_id: c.receiptId };
            }
        }
        return {
            decision: 'approve',
            ...base,
            reason: 'valid_action_bound_receipt',
            receipt_id: c.receiptId,
            subject: c.subject,
        };
    }
    /**
     * Look up the receipt a caller supplied for a given interruption. Accepts:
     *   - a Map / plain object keyed by callId OR tool name
     *   - an array of receipts (matched by claim.action_type for this tool call)
     */
    function lookupReceipt(receipts, interruption) {
        if (receipts == null)
            return null;
        const callId = interruptionCallId(interruption);
        const toolName = interruptionToolName(interruption);
        if (receipts instanceof Map) {
            if (callId != null && receipts.has(callId))
                return receipts.get(callId);
            if (toolName != null && receipts.has(toolName))
                return receipts.get(toolName);
            return null;
        }
        if (Array.isArray(receipts)) {
            const args = interruptionArgs(interruption);
            const action = args === null ? null : deriveAction(actionFor, toolName, args, interruptionCallId(interruption));
            if (!action)
                return null;
            return receipts.find((r) => r?.payload?.claim?.action_type === action) ?? null;
        }
        if (typeof receipts === 'object') {
            if (callId != null && Object.prototype.hasOwnProperty.call(receipts, callId))
                return receipts[callId];
            if (toolName != null && Object.prototype.hasOwnProperty.call(receipts, toolName))
                return receipts[toolName];
            return null;
        }
        return null;
    }
    /**
     * Resolve EVERY pending tool-approval interruption on a run result, driving the
     * SDK's own approve/reject. Returns the decisions; the run is then resumed by
     * the caller via `run(agent, state)` (kept out of this adapter so it stays
     * testable without OpenAI).
     *
     * @param {object} runResult an Agents-SDK RunResult / StreamedRunResult with
     *   `.interruptions` (RunToolApprovalItem[]) and `.state` (RunState).
     * @param {object} ctx
     * @param {object|Map|Array} [ctx.receipts] caller-supplied receipts (see lookupReceipt).
     * @param {object} [ctx.state] override the state object to drive (defaults to runResult.state).
     */
    async function resolve(runResult, ctx = {}) {
        const interruptions = runResult?.interruptions ?? [];
        const state = ctx.state ?? runResult?.state ?? null;
        const receipts = ctx.receipts;
        const approved = [];
        const rejected = [];
        const decisions = [];
        // Release only when no runtime approval was attempted.
        const releasePending = async (d) => {
            if (!d.receipt_id)
                return;
            const p = pending.get(d.receipt_id);
            if (p) {
                await p.gate.release(d.receipt_id);
                pending.delete(d.receipt_id);
            }
        };
        // Finalize one-time consumption for a driven approve: commit in the gate and
        // also record the compound call-scoped key for the cross-call replay guard.
        const commitPending = async (d) => {
            if (!d.receipt_id)
                return;
            const p = pending.get(d.receipt_id);
            if (p) {
                try {
                    await p.gate.commit(d.receipt_id); // spend before runtime approval
                    if (p.callKey)
                        consumed.add(p.callKey);
                }
                finally {
                    pending.delete(d.receipt_id);
                }
            }
        };
        for (const interruption of interruptions) {
            const receipt = lookupReceipt(receipts, interruption);
            const d = await decide(interruption, receipt, { reserveOnly: true });
            decisions.push(d);
            if (d.decision === 'approve') {
                if (state && typeof state.approve === 'function') {
                    try {
                        const pendingApproval = d.receipt_id ? pending.get(d.receipt_id) : null;
                        // Commit first. Once the runtime sees approve, an effect may become
                        // inevitable; consumption must already be durable at that boundary.
                        await commitPending(d);
                        // The SDK item is mutable and remains owned by the host runtime.
                        // Re-read it after the final await and refuse if its tool, call id,
                        // or arguments drifted since verification. The receipt deliberately
                        // remains spent: authority reached the indeterminate boundary.
                        if (!matchesPendingOccurrence(interruption, pendingApproval)) {
                            d.decision = 'reject';
                            d.reason = 'interruption_drifted_after_authorization';
                            rejected.push(interruption);
                            if (state && typeof state.reject === 'function') {
                                try {
                                    await state.reject(interruption, { message: 'EMILIA: interruption_drifted_after_authorization' });
                                }
                                catch {
                                    // The authority is already consumed and runtime approval was
                                    // never called. Preserve the primary fail-closed reason.
                                }
                            }
                            continue;
                        }
                        await state.approve(interruption);
                        approved.push(interruption);
                    }
                    catch (err) {
                        d.decision = 'reject';
                        d.reason = 'approve_or_consumption_failed';
                        rejected.push(interruption);
                        if (state && typeof state.reject === 'function') {
                            await state.reject(interruption, { message: 'EMILIA: approve_or_consumption_failed' });
                        }
                    }
                }
                else {
                    await releasePending(d);
                    d.decision = 'reject';
                    d.reason = 'approval_runtime_unavailable';
                    rejected.push(interruption);
                }
            }
            else {
                rejected.push(interruption);
                if (state && typeof state.reject === 'function') {
                    await state.reject(interruption, { message: `EMILIA: ${d.reason}` });
                }
            }
        }
        return { approved, rejected, decisions };
    }
    return { decide, resolve };
}
const openaiAgentsExports = { requireReceiptForOpenAIAgent, _resetConsumed };
export default openaiAgentsExports;
//# sourceMappingURL=index.js.map