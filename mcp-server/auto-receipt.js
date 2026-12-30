// Generated from auto-receipt.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA Protocol — Auto-Receipt Middleware
 * @license Apache-2.0
 *
 * Wraps MCP tool call handlers and reports the outcome of every call to a receipt
 * server, as a behavioral receipt.
 *
 * Not available with an EMILIA API key (ep_... or ept_...). Such a receipt is an entity's
 * report about itself, and EMILIA does not accept those. With an API key, or with
 * no key, receipts stay off and nothing is sent. The EMILIA service currently
 * refuses its own auto-submit secret as well.
 *
 * To record what an approved action did, use the tool ep_report_outcome. For your
 * own tool handlers, withMcpReceiptGuard in @emilia-protocol/mcp-guard asks for the
 * approval, uses it up, runs the handler, and reports what ran when it is given
 * observedAction in receiptParams.
 *
 * Design principles:
 *   - Opt-in by default. Auto-receipt is disabled unless explicitly enabled.
 *   - Non-blocking. Receipt submission is fire-and-forget; it never delays the tool response.
 *   - Not silent. A receipt the server did not confirm is reported on stderr, and a
 *     refused credential turns receipts off.
 *   - Privacy-preserving. Sensitive fields are redacted before any data leaves the process.
 *   - Provenance-honest. Auto-generated receipts are always marked unilateral — they cannot
 *     be bilateral without counterparty confirmation.
 *
 * Usage:
 *   import { AutoReceiptMiddleware } from './auto-receipt.js';
 *
 *   const middleware = new AutoReceiptMiddleware({
 *     epApiUrl: 'https://receipts.example',
 *     epApiKey: process.env.RECEIPT_SERVER_KEY,
 *     optIn: true,
 *     entityId: 'my-mcp-server',
 *   });
 *
 *   const safeHandler = middleware.wrap('ep_trust_profile', originalHandler);
 *   const result = await safeHandler(args);
 *
 * @license Apache-2.0
 */
import crypto from 'crypto';
const { strictJsonGate } = await import('@emilia-protocol/verify/strict-json')
    .catch(() => import('../packages/verify/strict-json.js'));
// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
/**
 * Default EP API base URL. The bare domain redirects to this host, and requests
 * here and in index.ts refuse redirects, so the default must not redirect.
 */
export const DEFAULT_API_URL = 'https://www.emiliaprotocol.ai';
/**
 * Default fields whose values should never appear in a stored receipt.
 * Matched case-insensitively against all keys in input/output objects.
 */
const DEFAULT_SENSITIVE_FIELDS = [
    'password',
    'token',
    'key',
    'secret',
    'api_key',
    'apikey',
    'auth',
    'credential',
    'credentials',
    'authorization',
    'private_key',
    'access_token',
    'refresh_token',
    'client_secret',
    'bearer',
    'ssn',
    'credit_card',
    'card_number',
    'cvv',
    'pin',
];
/** Sentinel value replacing redacted field contents. */
const REDACTED_SENTINEL = '[REDACTED]';
/** Maximum auto-submit batch size (matches /api/receipts/auto-submit limit). */
const BATCH_MAX = 100;
/** Auto-submit endpoint path. */
const AUTO_SUBMIT_PATH = '/api/receipts/auto-submit';
const SUBMIT_TIMEOUT_MS = 15_000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
/** An EMILIA API key: ep_ of an entity, ept_ of an organization. Quotes or "Bearer" may be pasted along. */
const API_KEY = /^\W*(?:bearer\W+)?ept?_/i;
/** Told to whoever turns receipts on with an API key, or with no key at all. */
const NOT_WITH_AN_API_KEY = 'They are not available with an EMILIA API key: each one would be your own report about ' +
    'your own entity, and EMILIA does not accept those. Nothing is sent. To record what an approved ' +
    'action did, use ep_report_outcome. To record how another entity did, use ep_submit_receipt.';
/** The reason in a server's answer: of the whole request, or of each refused receipt. */
function reasonIn(answer, body = '') {
    const refused = [answer?.validation_errors, answer?.db_errors].flat()
        .map((item) => item?.reason).filter(Boolean);
    return answer?.detail || answer?.error || [...new Set(refused)].join('; ') || body || 'no reason given';
}
/**
 * Validate and normalize the configured EP API base URL.
 *
 * @param {string} value  Candidate base URL (e.g. config.epApiUrl).
 * @returns {string}      Normalized URL with no trailing slash or hash.
 */
function secureApiUrl(value) {
    const parsed = new URL(value);
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const loopback = host === 'localhost' || host === '::1' || /^127(?:\.\d{1,3}){3}$/.test(host);
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
        throw new Error('epApiUrl must use HTTPS (HTTP is allowed only for loopback development)');
    }
    if (parsed.username || parsed.password)
        throw new Error('epApiUrl must not contain credentials');
    parsed.hash = '';
    return parsed.toString().replace(/\/+$/, '');
}
// ---------------------------------------------------------------------------
// AutoReceiptMiddleware
// ---------------------------------------------------------------------------
export class AutoReceiptMiddleware {
    /**
     * Create an AutoReceiptMiddleware instance.
     *
     * @param {object} config
     * @param {string}   [config.epApiUrl='https://www.emiliaprotocol.ai']
     *   Base URL of the EP API. Must not include a trailing slash.
     * @param {string}   [config.epApiKey='']
     *   The receipt server's credential, sent as X-EP-Auto-Key. Not an EMILIA API
     *   key: with one, or without a credential, receipts stay off.
     * @param {boolean}  [config.optIn=false]
     *   Master switch. Auto-receipt does nothing unless this is true.
     *   Agents must explicitly call ep_configure_auto_receipt to enable.
     * @param {string[]} [config.sensitiveFields=[]]
     *   Additional field names to redact, merged with the built-in defaults.
     * @param {string}   [config.entityId='']
     *   The entity ID attributed as the submitter of every auto-generated receipt.
     *   Typically the MCP server operator's entity slug.
     */
    epApiUrl;
    epApiKey;
    optIn;
    entityId;
    sensitiveFields;
    _pending;
    _flushScheduled;
    _changes;
    _lastReport;
    constructor(config = {}) {
        this.epApiUrl = secureApiUrl(config.epApiUrl || DEFAULT_API_URL);
        this.epApiKey = String(config.epApiKey || '').trim();
        this.optIn = config.optIn === true && !this._refusal();
        this.entityId = config.entityId || '';
        this.sensitiveFields = [
            ...DEFAULT_SENSITIVE_FIELDS,
            ...(config.sensitiveFields || []).map(f => f.toLowerCase()),
        ];
        /** Pending receipts buffer — drained asynchronously. @type {object[]} */
        this._pending = [];
        this._flushScheduled = false;
        this._changes = 0;
        this._lastReport = '';
        if (config.optIn === true && !this.optIn)
            this._report(`Automatic receipts are off. ${this._refusal()}`);
    }
    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------
    /**
     * Wrap a tool handler function with auto-receipt instrumentation.
     *
     * The returned wrapper is a drop-in replacement: it accepts the same
     * arguments, returns the same result, and throws the same errors.
     * Auto-receipt runs asynchronously in the background.
     *
     * @param {string}   toolName  The MCP tool name (used as context.task_type).
     * @param {Function} handler   Original async tool handler: (args) => Promise<any>.
     * @returns {Function}         Wrapped handler with identical signature.
     */
    wrap(toolName, handler) {
        if (typeof handler !== 'function') {
            throw new TypeError(`AutoReceiptMiddleware.wrap: handler for "${toolName}" must be a function`);
        }
        /** @param {object} args  Tool call arguments, forwarded to `handler` unchanged. */
        return async (args) => {
            const start = Date.now();
            let result;
            let error = null;
            try {
                result = await handler(args);
                return result;
            }
            catch (err) {
                error = err;
                throw err;
            }
            finally {
                // Always runs — even if the handler throws.
                const latencyMs = Date.now() - start;
                if (this.optIn) {
                    // Generate the receipt draft outside the hot path.
                    // Errors here must never surface to the tool caller.
                    try {
                        const receipt = this.generateReceiptDraft(toolName, args, result, latencyMs, error);
                        this._enqueue(receipt);
                    }
                    catch (draftErr) {
                        // Receipt generation must never affect tool behavior.
                        this._report(`An automatic receipt could not be written. ${draftErr.message}`);
                    }
                }
            }
        };
    }
    /**
     * Generate a receipt draft from a tool call's metadata.
     *
     * The draft conforms to the EP receipt schema and is marked
     * auto_generated: true with provenance 'unilateral'.
     *
     * @param {string}  toolName   MCP tool name.
     * @param {object}  input      Tool input arguments (will be redacted).
     * @param {any}     output     Tool output (will be redacted if object).
     * @param {number}  latencyMs  Wall-clock latency in milliseconds.
     * @param {Error|null} error   The error thrown by the handler, if any.
     * @returns {object}           EP receipt draft.
     */
    generateReceiptDraft(toolName, input, output, latencyMs, error) {
        const completed = error == null;
        const errorOccurred = !completed;
        // Sanitize inputs before storing.
        const safeInput = input && typeof input === 'object'
            ? this.redactSensitive(input)
            : {};
        // Only include output metadata (type + size), never raw output content,
        // to prevent inadvertent PII storage in receipt payloads.
        const outputMeta = this._outputMeta(output);
        const draft = {
            // Who is submitting this receipt (the MCP server operator).
            entity_id: this.entityId || 'unknown',
            // Counterparty is unknown in unilateral auto-receipts.
            counterparty_id: 'auto',
            // Synthetic transaction reference: tool + timestamp + random suffix
            // for idempotency on the EP side.
            transaction_ref: `auto_${toolName}_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
            // Behavioral context.
            context: {
                task_type: toolName,
                input_keys: Object.keys(safeInput),
                modality: 'mcp_tool',
            },
            // Observable outcome signals.
            outcome: {
                completed,
                latency_ms: latencyMs,
                error_occurred: errorOccurred,
                error_type: errorOccurred ? (error.name || 'Error') : null,
                output_type: outputMeta.type,
                output_size_chars: outputMeta.sizeChars,
            },
            // Provenance: unilateral — submitted by one party without counterparty confirmation.
            provenance: 'unilateral',
            // Metadata markers.
            auto_generated: true,
            generated_at: new Date().toISOString(),
        };
        return draft;
    }
    /**
     * Deep-clone an object and replace sensitive field values with REDACTED_SENTINEL.
     *
     * Matching is case-insensitive and checks whether any sensitive term appears
     * as a substring of the field name, to catch variants like `api_key_v2` or
     * `authorizationHeader`.
     *
     * @param {object} obj  Object to sanitize. Must be a plain object or array.
     * @returns {object}    Deep-cloned object with sensitive values replaced.
     */
    redactSensitive(obj) {
        return this._deepRedact(obj);
    }
    /**
     * Turn receipts on or off at runtime.
     * Called by the ep_configure_auto_receipt tool handler.
     *
     * Turning them on asks the server first, with an empty batch, which stores
     * nothing. A server that takes the credential answers 400, for the empty batch.
     * After any other error receipts stay off.
     *
     * @param {boolean} enabled   Whether to enable auto-receipt.
     * @param {string}  entityId  Entity ID to attribute receipts to.
     * @returns {Promise<string|null>} Why receipts are off although asked for, or null.
     */
    async configure(enabled, entityId) {
        this.optIn = false;
        this._changes += 1;
        if (!enabled)
            return null;
        const change = this._changes;
        try {
            await this._submitBatch([]);
        }
        catch (err) {
            if (err.status !== 400)
                return this._printable(`Automatic receipts are off. ${err.message}`);
        }
        if (change !== this._changes)
            return 'Automatic receipts were changed again before the server answered.';
        if (entityId)
            this.entityId = entityId;
        this.optIn = true;
        return null;
    }
    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------
    /** Why this instance may not send receipts at all, or null. */
    _refusal() {
        return !this.epApiKey || API_KEY.test(this.epApiKey) ? NOT_WITH_AN_API_KEY : null;
    }
    /** Write to stderr. The same line is not repeated until a batch is stored. */
    _report(message) {
        const line = this._printable(message);
        if (line === this._lastReport)
            return;
        this._lastReport = line;
        console.warn(`[AutoReceipt] ${line}`);
    }
    /**
     * Text for the log or the agent: one line, no control characters, and not the
     * credential. fetch quotes a header value it cannot send, and a server may
     * quote what it got.
     */
    _printable(text) {
        const safe = this.epApiKey ? text.replaceAll(this.epApiKey, REDACTED_SENTINEL) : text;
        return safe.replace(/[\p{C}\s]+/gu, ' ').trim().slice(0, 500);
    }
    /**
     * Enqueue a receipt draft for async submission.
     * Schedules a microtask flush if one is not already pending.
     *
     * @param {object} receipt
     */
    _enqueue(receipt) {
        this._pending.push(receipt);
        if (!this._flushScheduled) {
            this._flushScheduled = true;
            // Use setImmediate (Node) or Promise.resolve (browsers) to stay
            // outside the current call stack without blocking I/O.
            setImmediate(() => this._flush());
        }
    }
    /**
     * Drain the pending queue and submit to the EP auto-submit endpoint.
     * Batches receipts up to BATCH_MAX per HTTP request.
     * Never throws — errors are reported, to protect the calling MCP tool.
     */
    async _flush() {
        this._flushScheduled = false;
        if (!this.optIn)
            this._pending = []; // Turned off since they were queued.
        if (!this._pending.length)
            return;
        // Drain a snapshot; new receipts may arrive while we await.
        const batch = this._pending.splice(0, BATCH_MAX);
        try {
            const answer = await this._submitBatch(batch);
            if (answer.rejected)
                this._report(`The server refused automatic receipts: ${reasonIn(answer)}`);
            else
                this._lastReport = '';
        }
        catch (err) {
            // A refused credential will be refused again. Anything else may pass.
            if (err.status === 401 || err.status === 403 || this._refusal())
                this.optIn = false;
            this._report(`Automatic receipts ${this.optIn ? 'were not confirmed' : 'are off'}. ${err.message}`);
            // Do not re-enqueue — dropped receipts are preferable to infinite retries
            // that could destabilise the MCP server under network partitions.
        }
        // If more accumulated during the flush, schedule another pass.
        if (this._pending.length > 0 && !this._flushScheduled) {
            this._flushScheduled = true;
            setImmediate(() => this._flush());
        }
    }
    /**
     * HTTP POST a batch of receipts to the EP auto-submit endpoint.
     *
     * @param {object[]} receipts
     * @returns {Promise<object>} API response body.
     * @throws with the server's reason, and its HTTP status as `status`.
     */
    async _submitBatch(receipts) {
        const refusal = this._refusal();
        if (refusal)
            throw new Error(refusal);
        const url = `${this.epApiUrl}${AUTO_SUBMIT_PATH}`;
        const { host } = new URL(url);
        const failure = (reason, status) => Object.assign(new Error(`${host} ${reason}`), { status });
        const res = await fetch(url, {
            method: 'POST',
            redirect: 'error',
            signal: AbortSignal.timeout(SUBMIT_TIMEOUT_MS),
            headers: {
                'Content-Type': 'application/json',
                'X-EP-Auto-Key': this.epApiKey,
            },
            body: JSON.stringify({ receipts }),
        }).catch((err) => { throw failure(`could not be reached: ${err.cause?.message || err.message}`); });
        const body = await res.text();
        if (Buffer.byteLength(body, 'utf8') > MAX_RESPONSE_BYTES) {
            throw failure(`answered with more than ${MAX_RESPONSE_BYTES} bytes`);
        }
        let answer = body ? null : {};
        if (body && strictJsonGate(body).ok)
            answer = JSON.parse(body);
        if (!res.ok)
            throw failure(`answered HTTP ${res.status}: ${reasonIn(answer, body)}`, res.status);
        if (!answer || typeof answer !== 'object' || Array.isArray(answer))
            throw failure('returned invalid JSON');
        return answer;
    }
    /**
     * Recursively redact sensitive keys from a value.
     *
     * @param {any}    value       Current node being traversed.
     * @param {number} [depth=0]  Recursion depth guard.
     * @returns {any}              Sanitized clone.
     */
    _deepRedact(value, depth = 0) {
        // Guard against circular structures and extremely deep objects.
        if (depth > 10)
            return '[DEPTH_LIMIT]';
        if (Array.isArray(value)) {
            return value.map(item => this._deepRedact(item, depth + 1));
        }
        if (value !== null && typeof value === 'object') {
            /** @type {Record<string, any>} */
            const out = {};
            for (const [k, v] of Object.entries(value)) {
                if (this._isSensitiveKey(k)) {
                    out[k] = REDACTED_SENTINEL;
                }
                else {
                    out[k] = this._deepRedact(v, depth + 1);
                }
            }
            return out;
        }
        // Primitives pass through unchanged.
        return value;
    }
    /**
     * Return true if a field name matches any sensitive term.
     *
     * @param {string} key
     * @returns {boolean}
     */
    _isSensitiveKey(key) {
        const lower = key.toLowerCase();
        return this.sensitiveFields.some(term => lower.includes(term));
    }
    /**
     * Produce safe metadata about tool output without storing its contents.
     *
     * @param {any} output
     * @returns {{ type: string, sizeChars: number|null }}
     */
    _outputMeta(output) {
        if (output === undefined || output === null) {
            return { type: 'null', sizeChars: 0 };
        }
        if (typeof output === 'string') {
            return { type: 'string', sizeChars: output.length };
        }
        if (typeof output === 'object') {
            try {
                const serialized = JSON.stringify(output);
                return { type: 'object', sizeChars: serialized.length };
            }
            catch {
                return { type: 'object', sizeChars: null };
            }
        }
        return { type: typeof output, sizeChars: null };
    }
}
