#!/usr/bin/env node
// Generated from index.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA Protocol — MCP Server
 * @license Apache-2.0
 *
 * Exact-action approval tools for AI agents.
 * Add this server to an MCP-compatible client to request authorization before
 * a consequential action, check the signoff, and verify its receipt.
 *
 * DEFAULT ACTION FRONT DOOR:
 *   ep_guard_action    — Request authorization for the exact action
 *   ep_check_signoff   — Check pending, denied, approved, or consumed state, and what was reported
 *   ep_report_outcome  — State what an approved action really did
 *   ep_verify_receipt  — Verify the stored receipt and anchor
 *
 * V1.0 ADDITIONS:
 *   ep_create_delegation    — Create a delegation record (principal → agent)
 *   ep_verify_delegation    — Verify an agent's delegation for an action
 *   ep_trust_gate           — Pre-action trust check (canonical gate)
 *   ep_batch_submit         — Batch receipt submission (up to 50)
 *   ep_domain_score         — Per-domain trust breakdown
 *
 * SPRINT 4A: Attribution Chain
 *   ep_delegation_judgment  — Principal delegation authority (how well they choose agents)
 *
 * SPRINT 5A: Privacy-Preserving Commitment Proof layer
 *   ep_generate_zk_proof    — Prove trust threshold without revealing receipt contents or counterparties
 *   ep_verify_zk_proof      — Verify a commitment trust proof by proof_id (public, no transaction history revealed)
 *
 * EP HANDSHAKE (structured identity exchange):
 *   ep_initiate_handshake    — Initiate a structured identity exchange between parties
 *   ep_add_presentation      — Add an identity presentation (proof) to a handshake
 *   ep_verify_handshake      — Evaluate handshake presentations against policy
 *   ep_get_handshake         — Get full handshake state
 *   ep_revoke_handshake      — Revoke an active handshake
 *
 * EP COMMIT (signed authorization token for high-stakes machine actions):
 *   ep_issue_commit          — Issue a signed EP Commit before a high-stakes action
 *   ep_verify_commit         — Verify a commit's signature, status, and validity
 *   ep_get_commit_status     — Get current state of a commit
 *   ep_revoke_commit         — Revoke an active commit
 *   ep_bind_receipt_to_commit — Bind a post-action receipt to a commit
 *
 * Setup:
 *   EP_BASE_URL=https://www.emiliaprotocol.ai
 *   EP_API_KEY=ep_live_...  (for authenticated writes; registration is public)
 *   EP_APPROVER_ID=ep:approver:...  (who has to approve what ep_guard_action holds)
 *
 * @license Apache-2.0
 */
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema, ListResourcesRequestSchema, ListResourceTemplatesRequestSchema, ReadResourceRequestSchema, ListPromptsRequestSchema, GetPromptRequestSchema, } from '@modelcontextprotocol/sdk/types.js';
import { AutoReceiptMiddleware, DEFAULT_API_URL } from './auto-receipt.js';
/** @type {(raw: string) => { ok: boolean, reason?: string }} */
let strictJsonGate;
try {
    ({ strictJsonGate } = await import('@emilia-protocol/verify/strict-json'));
}
catch {
    ({ strictJsonGate } = await import('../packages/verify/strict-json.js'));
}
const MAX_API_RESPONSE_BYTES = 8 * 1024 * 1024;
const API_TIMEOUT_MS = 15_000;
/** @param {string} hostname */
function isLoopbackHost(hostname) {
    const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return normalized === 'localhost' || normalized === '::1' || /^127(?:\.\d{1,3}){3}$/.test(normalized);
}
/**
 * @param {string} value
 * @param {string} [label]
 */
export function normalizeSecureBaseUrl(value, label = 'EP_BASE_URL') {
    const parsed = new URL(value);
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
        throw new Error(`${label} must use HTTPS (HTTP is allowed only for loopback development)`);
    }
    if (parsed.username || parsed.password)
        throw new Error(`${label} must not contain credentials`);
    parsed.hash = '';
    return parsed.toString().replace(/\/+$/, '');
}
const BASE_URL = normalizeSecureBaseUrl(process.env.EP_BASE_URL || DEFAULT_API_URL);
const API_KEY = process.env.EP_API_KEY || '';
const APPROVER_ID = process.env.EP_APPROVER_ID || '';
/** Set by whoever runs the server, never by the agent: may the agent use approvals up itself? */
const AGENT_MAY_CONSUME = process.env.EP_ALLOW_AGENT_CONSUME === 'true';
/** How the agent behind this server is named as the system that used an approval. */
const AGENT_SYSTEM = 'mcp-agent';
// =============================================================================
// Auto-Receipt Middleware (Sprint 2)
// =============================================================================
/**
 * Global middleware instance. Shared across all tool calls in this process.
 *
 * Opt-in is false by default — agents must call ep_configure_auto_receipt
 * to enable. The entity_id and epApiKey are pre-populated from environment
 * variables so the operator doesn't need to expose them to the agent.
 *
 * EP_API_KEY is not used here: receipts are not available with an API key.
 */
const autoReceipt = new AutoReceiptMiddleware({
    epApiUrl: process.env.EP_AUTO_RECEIPT_URL || DEFAULT_API_URL,
    epApiKey: process.env.EP_AUTO_RECEIPT_KEY,
    optIn: process.env.EP_AUTO_RECEIPT_OPT_IN === 'true',
    entityId: process.env.EP_AUTO_RECEIPT_ENTITY_ID || '',
});
/**
 * @param {string} path
 * @param {{ method?: string, auth?: boolean, body?: any }} [opts]
 * @returns {Promise<Record<string, any>>}
 */
async function epFetch(path, opts) {
    const options = opts || {};
    const url = `${BASE_URL}${path}`;
    const headers = {
        'Content-Type': 'application/json',
        ...(options.auth && API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {}),
    };
    const res = await fetch(url, {
        method: options.method || 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(API_TIMEOUT_MS),
        headers,
        body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const raw = await res.text();
    if (Buffer.byteLength(raw, 'utf8') > MAX_API_RESPONSE_BYTES) {
        throw new Error(`EP API response exceeds ${MAX_API_RESPONSE_BYTES} bytes`);
    }
    let data = {};
    if (raw) {
        const gate = strictJsonGate(raw);
        if (!gate.ok)
            throw new Error(`EP API returned ambiguous or invalid JSON: ${gate.reason}`);
        data = JSON.parse(raw);
    }
    if (!res.ok) {
        // The handshake routes wrap the reason: { error: { code, message, detail } }.
        const wrapped = data.error && typeof data.error === 'object' ? data.error : null;
        const reason = wrapped ? [wrapped.message, wrapped.detail].filter(Boolean).join(': ') : data.error || data.detail;
        // `code` is the last part of the problem type, for example "receipt_not_consumed".
        const code = wrapped?.code || String(data.type || '').split('/').pop();
        throw Object.assign(new Error(reason || `EP API error: ${res.status}`), { status: res.status, code });
    }
    return data;
}
/** No answer, or a fault of the service: the request may or may not have been carried out. */
const unanswered = (err) => !err.status || err.status >= 500;
const HOW_TO_CONSUME = AGENT_MAY_CONSUME
    ? '\nIf no executor guards this action, call ep_consume_approval with this receipt_id and action_hash right before you run it.'
    : '';
/**
 * What was approved, by whom, when it was used and what was reported, from the
 * evidence of the receipt. If the evidence cannot be read, that is said instead.
 */
async function wholePicture(receiptId) {
    let evidence;
    try {
        evidence = await epFetch(`/api/v1/trust-receipts/${encodeURIComponent(receiptId)}/evidence`, { auth: true });
    }
    catch (err) {
        return `details: not available (${err.message})`;
    }
    const approved = evidence.action?.approved_values;
    const values = Object.entries(approved || {}).map(([field, value]) => `${field} ${JSON.stringify(value)}`);
    const signoff = evidence.signoff || {};
    const approvals = (signoff.approvals || [])
        .map(({ approver_id, approved_at, approver_key_class }) => `${approver_id} at ${approved_at}${approver_key_class === 'A' ? ', on their own device' : ''}`);
    const { consumed_at, consumed_by_system } = evidence.consume || {};
    // An approval stops counting when its approver loses the authority. It was given all the same.
    const nobody = signoff.required
        ? `${signoff.approver_id ? `${signoff.approver_id}, whose approval no longer counts` : 'nobody whose approval counts now'} (${signoff.approval_refusal})`
        : 'nobody: policy did not require it';
    return [
        `approved: ${values.join(', ') || (approved === undefined ? 'not shown by this EMILIA service' : 'only its hash is on file')}`,
        `approved_by: ${approvals.join('; ') || nobody}`,
        `used: ${consumed_at ? `${consumed_at} by ${consumed_by_system ? JSON.stringify(consumed_by_system) : 'an unnamed system'}` : 'not yet'}`,
        ...(consumed_at ? [outcomeOf(evidence.execution)] : []),
    ].join('\n');
}
/** The report on file, always as what it is: the statement of whoever reported. */
function outcomeOf(report) {
    if (report === undefined)
        return 'outcome: this EMILIA service does not show whether one was reported.';
    if (!report) {
        return 'outcome: used, outcome not reported. Whether the action ran is not on file. ' +
            'If it ran, report it with ep_report_outcome.';
    }
    // A newer service may know more outcomes. Those are passed on by name, never as done.
    const reportedAs = report.status === 'executed' ? 'done'
        : report.status === 'execution_drift' ? 'DIFFERENT from what was approved' : report.status;
    const differences = (report.different || [])
        .map(({ field, approved, stated }) => `${field} approved ${JSON.stringify(approved)}, reported ${JSON.stringify(stated)}`);
    return [
        `outcome: reported as ${reportedAs} at ${report.reported_at} by ${report.reported_by}` +
            `${report.execution_id ? ` (reference ${JSON.stringify(report.execution_id)})` : ''}`,
        ...(differences.length ? [`  different: ${differences.join('; ')}`] : []),
        ...(report.as_approved?.length ? [`  stated, as approved: ${report.as_approved.join(', ')}`] : []),
        ...(report.not_stated?.length ? [`  not stated: ${report.not_stated.join(', ')}`] : []),
        '  This is the statement of whoever reported it. EMILIA compared it with the approval and checked nothing else.',
    ].join('\n');
}
// =============================================================================
// Tool definitions — trust-profile-first
// =============================================================================
const TOOLS = [
    // ═══════════════════════════════════════════════════════════════════════════
    // HERO — the gate. Use these before any irreversible action. This is the product.
    // ═══════════════════════════════════════════════════════════════════════════
    {
        name: 'ep_guard_action',
        description: 'Request authorization before an irreversible action: payments, wire transfers, fund releases, ' +
            'deletions, record or account changes, or sending messages with real-world effect. ' +
            'Submits the exact action for policy evaluation and human authorization. This MCP tool ' +
            'does not itself sit at the executor choke point: even after approval, the executor MUST ' +
            'match the returned action_hash and atomically consume the receipt before effect. If ' +
            'BLOCKED, poll ep_check_signoff with the receipt_id.',
        inputSchema: {
            type: 'object',
            properties: {
                organization_id: { type: 'string', description: 'The organization this action belongs to.' },
                action_type: { type: 'string', description: 'Kind of action, e.g. "large_payment_release", "vendor_bank_account_change", "ai_agent_payment_action".' },
                target_resource_id: { type: 'string', description: 'What is being acted on — an invoice id, account id, or record id.' },
                amount: { type: 'number', description: 'Amount, for payments/releases.' },
                currency: { type: 'string', description: 'ISO currency code, e.g. "USD".' },
                destination: { type: 'string', description: 'Where funds or data are going (account, address).' },
                summary: { type: 'string', description: 'One-line, human-readable description the approver will see.' },
                risk_flags: { type: 'array', items: { type: 'string' }, description: 'Optional risk signals, e.g. ["new_destination","after_hours"].' },
                approver_id: { type: 'string', description: 'The person who has to approve: the ID they enrolled with, e.g. "ep:approver:jchen-controller". Ask the user for it, never guess. Ignored when the server is configured with EP_APPROVER_ID.' },
            },
            required: ['organization_id', 'action_type', 'target_resource_id'],
        },
    },
    {
        name: 'ep_check_signoff',
        description: 'Poll a pending authorization after ep_guard_action returns BLOCKED. Pass the ' +
            'receipt_id. Returns PENDING, APPROVED_PENDING_CONSUME, CONSUMED, or DENIED. Approval ' +
            'alone is not permission to execute: the executor must match action_hash and atomically ' +
            'consume the receipt at its own choke point. Once approved it also shows what was ' +
            'approved, by whom, when the approval was used, and what was reported to have happened.',
        inputSchema: {
            type: 'object',
            properties: {
                receipt_id: { type: 'string', description: 'The receipt_id returned by ep_guard_action.' },
            },
            required: ['receipt_id'],
        },
    },
    {
        name: 'ep_report_outcome',
        description: 'Record what ran, after an approved action was carried out by you or by the executor. ' +
            'State the values that were REALLY used, taken from the call that was made or from its ' +
            'result, never copied from the approval. Leave out what you do not know: the record then ' +
            'says "not stated". One report per approval, so state every value you know, in the same ' +
            'format as in ep_guard_action: values are compared exactly, and one that differs from the ' +
            'approval is recorded as a difference. The report is your own statement: ' +
            'EMILIA compares it with the approval and checks nothing else. Do NOT call this for an ' +
            'action that failed, or when you do not know whether it ran.',
        inputSchema: {
            type: 'object',
            properties: {
                receipt_id: { type: 'string', description: 'The receipt_id returned by ep_guard_action.' },
                target_resource_id: { type: 'string', description: 'What it really acted on: an ID as in ep_guard_action.' },
                amount: { type: 'number', description: 'The amount that was really used.' },
                currency: { type: 'string', description: 'The currency that was really used.' },
                destination: { type: 'string', description: 'Where the funds or data really went.' },
                reference: { type: 'string', description: 'Optional: the ID the other side gave it, e.g. a payment ID.' },
            },
            required: ['receipt_id'],
        },
    },
    {
        name: 'ep_consume_approval',
        description: 'Use an approval up, right before you run exactly the approved action, once. Only for ' +
            'actions that no executor guards. This is the WEAKER form: an executor that consumes the ' +
            'approval itself cannot run anything else, while here only you keep that promise. If the ' +
            'answer is anything but CONSUMED, do not run the action. Afterwards call ep_report_outcome.',
        inputSchema: {
            type: 'object',
            properties: {
                receipt_id: { type: 'string', description: 'The receipt_id returned by ep_guard_action.' },
                action_hash: { type: 'string', description: 'The action_hash returned by ep_guard_action for the action you are about to run.' },
            },
            required: ['receipt_id', 'action_hash'],
        },
    },
    // PRIMARY: Trust profile (canonical read surface)
    {
        name: 'ep_trust_profile',
        description: 'Get an entity\'s full trust profile. This is the CANONICAL way to check trust in EP. ' +
            'Returns behavioral rates (completion, retry, abandon, dispute), signal breakdowns, ' +
            'provenance composition, consistency, anomaly alerts, current confidence, historical establishment, ' +
            'and dispute summary. Use this before transacting with any counterparty or installing any software.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: {
                    type: 'string',
                    description: 'Entity ID (slug like "merchant-xyz") or UUID',
                },
            },
            required: ['entity_id'],
        },
    },
    // PRIMARY: Trust evaluation (policy consumption)
    {
        name: 'ep_trust_evaluate',
        description: 'Evaluate an entity against a trust policy. Returns a Trust Decision (allow/review/deny) with specific failure reasons. ' +
            'Built-in policies: "strict" (high-value), "standard" (normal), "permissive" (low-risk), "discovery" (allow unevaluated). ' +
            'Accepts optional context for context-aware evaluation. Use this to make routing and payment decisions.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: {
                    type: 'string',
                    description: 'Entity ID to evaluate',
                },
                policy: {
                    type: 'string',
                    description: 'Policy name: "strict", "standard", "permissive", "discovery"',
                },
                context: {
                    type: 'object',
                    description: 'Context key for context-aware evaluation: { task_type, category, geo, modality, value_band }',
                },
            },
            required: ['entity_id'],
        },
    },
    // PRIMARY: Submit receipt
    {
        name: 'ep_submit_receipt',
        description: 'Submit a transaction receipt to the EP ledger. Requires an API key. ' +
            'Receipts are append-only, cryptographically hashed, and chain-linked. ' +
            'transaction_ref is REQUIRED. agent_behavior is the strongest signal.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string', description: 'Entity to evaluate' },
                transaction_ref: { type: 'string', description: 'External transaction reference (required)' },
                transaction_type: {
                    type: 'string',
                    enum: ['purchase', 'service', 'task_completion', 'delivery', 'return'],
                },
                agent_behavior: {
                    type: 'string',
                    enum: ['completed', 'retried_same', 'retried_different', 'abandoned', 'disputed'],
                    description: 'Observable behavioral outcome (strongest Phase 1 signal)',
                },
                delivery_accuracy: { type: 'number', description: '0-100' },
                product_accuracy: { type: 'number', description: '0-100' },
                price_integrity: { type: 'number', description: '0-100' },
                return_processing: { type: 'number', description: '0-100' },
                claims: { type: 'object', description: 'Structured claims (delivered, on_time, price_honored, as_described)' },
                evidence: { type: 'object', description: 'Supporting evidence references' },
                context: {
                    type: 'object',
                    description: 'Context key: { task_type, category, geo, modality, value_band, risk_class }',
                },
            },
            required: ['entity_id', 'transaction_type', 'transaction_ref'],
        },
    },
    // SECONDARY
    {
        name: 'ep_search_entities',
        description: 'Search the EP registry for entities by name, capability, or category. ' +
            'Read-only, no side effects. Returns a list of matching entities with their ' +
            'ids, types, and current trust scores — use it to discover an entity before ' +
            'evaluating or referencing it.',
        inputSchema: {
            type: 'object',
            properties: {
                query: { type: 'string', description: 'Search query' },
                entity_type: { type: 'string', description: 'Optional filter — restrict results to a single entity type.', enum: ['agent', 'merchant', 'service_provider', 'github_app', 'github_action', 'mcp_server', 'npm_package', 'chrome_extension', 'shopify_app', 'marketplace_plugin', 'agent_tool'] },
            },
            required: ['query'],
        },
    },
    {
        name: 'ep_verify_receipt',
        description: 'Ask the configured EMILIA service to verify a stored trust receipt and ' +
            'report its hash and anchor status. Read-only, but not an offline verifier: ' +
            'the result is the service response for the supplied receipt_id.',
        inputSchema: {
            type: 'object',
            properties: {
                receipt_id: { type: 'string', description: 'Receipt ID (ep_rcpt_...)' },
            },
            required: ['receipt_id'],
        },
    },
    {
        name: 'ep_register_entity',
        description: 'Create a new entity in the EP registry. SIDE EFFECT: persists the entity ' +
            'and returns its API key once — store it, it cannot be retrieved later. ' +
            'Public, no auth required. Use to onboard an agent or service before it ' +
            'submits receipts or is evaluated.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string', description: 'Unique slug for the entity (lowercase, hyphens), e.g. "acme-treasury-agent". Becomes its permanent id.' },
                display_name: { type: 'string', description: 'Human-readable name shown in trust profiles and receipts, e.g. "Acme Treasury Agent".' },
                entity_type: { type: 'string', description: 'What kind of actor this is — determines which trust policies apply.', enum: ['agent', 'merchant', 'service_provider', 'github_app', 'github_action', 'mcp_server', 'npm_package', 'chrome_extension', 'shopify_app', 'marketplace_plugin', 'agent_tool'] },
                description: { type: 'string', description: 'One or two sentences on what the entity does; used for discovery and capability matching.' },
                capabilities: { type: 'array', items: { type: 'string' }, description: 'Optional list of capability tags, e.g. ["payments","kyc"], used by ep_search_entities.' },
            },
            required: ['entity_id', 'display_name', 'entity_type', 'description'],
        },
    },
    {
        name: 'ep_leaderboard',
        description: 'List the top entities ranked by trust confidence. Read-only. Returns up to ' +
            'the requested limit (default 10, max 50) with scores, optionally filtered by ' +
            'entity_type. For discovery and benchmarking — for a go/no-go decision on a ' +
            'specific action, use ep_guard_action instead.',
        inputSchema: {
            type: 'object',
            properties: {
                limit: { type: 'number', description: 'Max entities (default 10, max 50)' },
                entity_type: { type: 'string', description: 'Optional filter — restrict results to a single entity type.', enum: ['agent', 'merchant', 'service_provider', 'github_app', 'github_action', 'mcp_server', 'npm_package', 'chrome_extension', 'shopify_app', 'marketplace_plugin', 'agent_tool'] },
            },
        },
    },
    // DUE PROCESS
    {
        name: 'ep_dispute_file',
        description: 'File a dispute against a receipt. Any affected party can challenge. ' +
            'Reasons: fraudulent_receipt, inaccurate_signals, identity_dispute, context_mismatch, duplicate_transaction, coerced_receipt, other. ' +
            'The receipt submitter has 7 days to respond.',
        inputSchema: {
            type: 'object',
            properties: {
                receipt_id: { type: 'string', description: 'Receipt ID to dispute (ep_rcpt_...)' },
                reason: { type: 'string', description: 'Reason for dispute' },
                description: { type: 'string', description: 'Explanation of the dispute' },
                evidence: { type: 'object', description: 'Supporting evidence' },
            },
            required: ['receipt_id', 'reason'],
        },
    },
    {
        name: 'ep_dispute_status',
        description: 'Look up the current state of a dispute by id. Read-only, public (no auth) — ' +
            'transparency is a protocol value. Returns the dispute status (open, ' +
            'under_review, upheld, rejected), the entity it concerns, and any resolution.',
        inputSchema: {
            type: 'object',
            properties: {
                dispute_id: { type: 'string', description: 'Dispute ID (ep_disp_...)' },
            },
            required: ['dispute_id'],
        },
    },
    {
        name: 'ep_report_trust_issue',
        description: 'Report a trust issue as a human. No authentication required. ' +
            'For when someone is wrongly downgraded, harmed by a trusted entity, or sees fraud. ' +
            'EP must never make trust more powerful than appeal.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string', description: 'Entity the report is about' },
                report_type: {
                    type: 'string',
                    enum: ['wrongly_downgraded', 'harmed_by_trusted_entity', 'fraudulent_entity', 'inaccurate_profile', 'other'],
                },
                description: { type: 'string', description: 'What happened' },
                contact_email: { type: 'string', description: 'Email for follow-up (optional)' },
            },
            required: ['entity_id', 'report_type', 'description'],
        },
    },
    // EP-SX: Software Trust
    {
        name: 'ep_appeal_dispute',
        description: 'Appeal a dispute resolution. Only dispute participants can appeal. ' +
            'Requires the dispute to be in upheld, reversed, or dismissed state. ' +
            '"Trust must never be more powerful than appeal."',
        inputSchema: {
            type: 'object',
            properties: {
                dispute_id: { type: 'string', description: 'The dispute ID to appeal' },
                reason: { type: 'string', description: 'Why the resolution should be reconsidered (min 10 chars)' },
                evidence: { type: 'object', description: 'Optional supporting evidence for the appeal' },
            },
            required: ['dispute_id', 'reason'],
        },
    },
    {
        name: 'ep_install_preflight',
        description: 'BEFORE installing or enabling third-party software an agent depends on — an npm ' +
            'package, GitHub app, browser extension, or MCP server — check it here. Evaluates the ' +
            'software against a fit-for-purpose trust policy and returns allow / review / deny with ' +
            'reasons covering publisher, requested permissions, provenance, and trust history.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string', description: 'Software entity ID (e.g. github_app:acme/code-helper)' },
                policy: {
                    type: 'string',
                    description: 'Software policy: github_private_repo_safe_v1, npm_buildtime_safe_v1, browser_extension_safe_v1, mcp_server_safe_v1, or standard EP policies',
                },
                context: {
                    type: 'object',
                    description: 'Install context: { host, install_scope, permission_class, data_sensitivity, execution_mode }',
                },
            },
            required: ['entity_id'],
        },
    },
    // EP-IX Identity Continuity
    {
        name: 'ep_principal_lookup',
        description: 'Look up a principal — the enduring actor behind entities. Returns bindings, controlled entities, and continuity history.',
        inputSchema: {
            type: 'object',
            properties: {
                principal_id: { type: 'string', description: 'Principal ID (e.g. ep_principal_abc)' },
            },
            required: ['principal_id'],
        },
    },
    {
        name: 'ep_lineage',
        description: 'View entity lineage — predecessors, successors, continuity decisions, and whitewashing flags. Use to check if an entity has suspicious continuity gaps.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string', description: 'Entity ID to check lineage for' },
            },
            required: ['entity_id'],
        },
    },
    {
        name: 'ep_list_policies',
        description: 'List all available trust policies with their requirements and families. Use to discover which policy to evaluate against.',
        inputSchema: { type: 'object', properties: {} },
    },
    // V1.0: Delegation
    {
        name: 'ep_create_delegation',
        description: 'Create a delegation record. WRITE: persists to the EP ledger that a human or ' +
            'principal authorizes an agent to act on their behalf, with scope, expiry, and ' +
            'optional constraints. Requires auth. Returns a delegation_id that later actions ' +
            'reference (via ep_verify_delegation) to prove authorization. Use when a principal ' +
            'grants an agent standing authority for a bounded set of actions.',
        inputSchema: {
            type: 'object',
            properties: {
                principal_id: { type: 'string', description: 'The principal (human/org) granting the delegation' },
                agent_entity_id: { type: 'string', description: 'The agent entity being authorized' },
                scope: { type: 'array', items: { type: 'string' }, description: 'List of permitted action types (e.g. ["purchase", "book", "send_email"])' },
                max_value_usd: { type: 'number', description: 'Maximum transaction value in USD this delegation authorizes (optional)' },
                expires_at: { type: 'string', description: 'ISO8601 expiry timestamp. If omitted, defaults to 24 hours.' },
                constraints: { type: 'object', description: 'Additional constraints (geo, merchant_category, etc.)' },
            },
            required: ['principal_id', 'agent_entity_id', 'scope'],
        },
    },
    // V1.0: Verify delegation
    {
        name: 'ep_verify_delegation',
        description: 'Verify that an agent currently holds a valid delegation from a principal for a specific action. ' +
            'Use this before accepting a task from an agent claiming to act on behalf of a human. ' +
            'Returns: valid/expired/not_found with scope details.',
        inputSchema: {
            type: 'object',
            properties: {
                delegation_id: { type: 'string', description: 'Delegation ID (ep_dlg_...)' },
                action_type: { type: 'string', description: 'The action type to check (must be in delegation scope)' },
            },
            required: ['delegation_id'],
        },
    },
    // V1.0: Trust gate
    {
        name: 'ep_trust_gate',
        description: 'Trust gate: check if an entity meets the required trust threshold BEFORE executing a high-stakes action. ' +
            'This is the canonical pre-action check. Always call this before: payments, sending messages on behalf of users, ' +
            'installing software, or any irreversible action. Returns allow/review/deny with reason.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string', description: 'Entity requesting to perform the action' },
                action: { type: 'string', description: 'Action being requested (e.g. "process_payment", "send_email", "install_package")' },
                policy: { type: 'string', description: 'Policy to enforce: "strict", "standard", "permissive". Default: "standard"' },
                value_usd: { type: 'number', description: 'Transaction value in USD (used for risk calibration)' },
                delegation_id: { type: 'string', description: 'If agent is acting on behalf of a human, the delegation ID' },
            },
            required: ['entity_id', 'action'],
        },
    },
    // V1.0: Batch receipt submission
    {
        name: 'ep_batch_submit',
        description: 'Submit multiple receipts atomically. All receipts share the same submitter (your API key). ' +
            'Useful for bulk reconciliation or recording a session of agent-entity interactions. ' +
            'Returns per-receipt success/failure. Max 50 receipts per batch.',
        inputSchema: {
            type: 'object',
            properties: {
                receipts: {
                    type: 'array',
                    description: 'Array of receipt objects (same schema as ep_submit_receipt)',
                    items: {
                        type: 'object',
                        properties: {
                            entity_id: { type: 'string' },
                            transaction_ref: { type: 'string' },
                            transaction_type: { type: 'string' },
                            agent_behavior: { type: 'string' },
                            delivery_accuracy: { type: 'number' },
                            product_accuracy: { type: 'number' },
                            price_integrity: { type: 'number' },
                            return_processing: { type: 'number' },
                        },
                        required: ['entity_id', 'transaction_ref', 'transaction_type'],
                    },
                },
            },
            required: ['receipts'],
        },
    },
    // Sprint 2: Auto-receipt configuration
    {
        name: 'ep_configure_auto_receipt',
        description: 'Turn automatic receipts for this session on or off. ' +
            'NOT AVAILABLE with an EMILIA API key: turning them on returns an error and nothing is sent. ' +
            'Each one would be your own report about your own entity, and EMILIA does not accept those. ' +
            'To record what an approved action did, use ep_report_outcome. To record how another entity ' +
            'did, use ep_submit_receipt. ' +
            'The setting is for a receipt server with its own credential (EP_AUTO_RECEIPT_KEY). ' +
            'The server is asked first, and receipts go on only if it accepts. The EMILIA service ' +
            'currently refuses its own credential as well.',
        inputSchema: {
            type: 'object',
            properties: {
                enabled: {
                    type: 'boolean',
                    description: 'Turn automatic receipts on (true) or off (false) for this session',
                },
                entity_id: {
                    type: 'string',
                    description: 'Entity ID to attribute auto-generated receipts to (your EP entity slug)',
                },
            },
            required: ['enabled', 'entity_id'],
        },
    },
    // V1.0: Domain score
    {
        name: 'ep_domain_score',
        description: 'Get an entity\'s trust score broken down by behavioral domain. ' +
            'Trust is not a scalar — an agent excellent at financial transactions may be unreliable at creative tasks. ' +
            'Domains: financial, code_execution, communication, delegation, infrastructure, content_creation, data_access. ' +
            'Returns per-domain confidence, evidence count, and behavioral rates.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string', description: 'Entity to query' },
                domains: {
                    type: 'array',
                    items: { type: 'string' },
                    description: 'Domains to query. If omitted, returns all domains.',
                },
            },
            required: ['entity_id'],
        },
    },
    // Sprint 5A: Privacy-Preserving Commitment Proof layer
    {
        name: 'ep_generate_zk_proof',
        description: 'Generate a privacy-preserving commitment proof. Proves a trust claim (e.g., score > 0.85 in the ' +
            'financial domain, or > 50 verified receipts) WITHOUT revealing receipt contents, counterparty ' +
            'identities, or transaction details. Uses HMAC-SHA256 commitments + Merkle trees. ' +
            'Returns a proof_id you can share publicly — verifiers call ep_verify_zk_proof with only the ' +
            'proof_id and learn nothing about your transaction history. ' +
            'Essential for privacy-sensitive contexts: healthcare (HIPAA), legal (privilege), ' +
            'finance (NDA/MNPI), and any situation where sharing transaction history is not possible. ' +
            'Requires your EP API key (you can only prove claims about your own entity).',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: {
                    type: 'string',
                    description: 'Your EP entity ID. Must match the API key used to authenticate.',
                },
                claim_type: {
                    type: 'string',
                    enum: ['score_above', 'domain_score_above', 'receipt_count_above'],
                    description: 'score_above: global behavioral score > threshold. ' +
                        'domain_score_above: per-domain score > threshold (requires domain). ' +
                        'receipt_count_above: total receipts > threshold (integer count).',
                },
                threshold: {
                    type: 'number',
                    description: '0.0–1.0 for score claims (e.g. 0.85 = 85th percentile behavioral score). ' +
                        'Positive integer for receipt_count_above (e.g. 50 = at least 50 receipts).',
                },
                domain: {
                    type: 'string',
                    enum: [
                        'financial', 'code_execution', 'communication', 'delegation',
                        'infrastructure', 'content_creation', 'data_access',
                    ],
                    description: 'Required for domain_score_above claims. Which behavioral domain to prove.',
                },
            },
            required: ['entity_id', 'claim_type', 'threshold'],
        },
    },
    {
        name: 'ep_verify_zk_proof',
        description: 'Verify a privacy-preserving commitment proof by proof_id. ' +
            'Returns whether the claim is currently valid — without revealing anything about the ' +
            'entity\'s transaction history, counterparties, or receipt contents. ' +
            'The proof holder shares only the proof_id. You verify without learning who they transacted with. ' +
            'Use this to accept trust claims from entities in privacy-sensitive industries ' +
            '(healthcare, legal, finance) who cannot share raw transaction history.',
        inputSchema: {
            type: 'object',
            properties: {
                proof_id: {
                    type: 'string',
                    description: 'The proof identifier (ep_zkp_...) shared by the proving entity.',
                },
            },
            required: ['proof_id'],
        },
    },
    // Sprint 4A: Delegation judgment
    {
        name: 'ep_delegation_judgment',
        description: 'Get a principal\'s delegation authority — how well they choose and authorize agents. ' +
            'High judgment principals consistently authorize well-behaved agents. ' +
            'Low judgment principals frequently authorize agents that fail, dispute, or abandon tasks. ' +
            'This signal is deliberately weak (0.15 weight per outcome): a single bad delegation should not ' +
            'define a principal, but a pattern of them should be legible. ' +
            'Returns: judgment_score (0–1), agents_authorized, good_outcome_rate, and signal counts.',
        inputSchema: {
            type: 'object',
            properties: {
                principal_id: {
                    type: 'string',
                    description: 'Principal entity ID or human identifier (e.g. ep_principal_abc or user@example.com)',
                },
            },
            required: ['principal_id'],
        },
    },
    // EP Commit — signed authorization token for high-stakes machine actions
    {
        name: 'ep_issue_commit',
        description: 'Issue a signed EP Commit before a high-stakes action. ' +
            'Returns a commit_id, decision (allow/deny/review), expiry, scope, and appeal path. ' +
            'The commit binds the agent to a specific action type, entity, and policy before execution.',
        inputSchema: {
            type: 'object',
            properties: {
                action_type: { type: 'string', description: 'Action type: install, connect, delegate, transact' },
                entity_id: { type: 'string', description: 'Entity requesting the commit' },
                principal_id: { type: 'string', description: 'Principal authorizing the action (optional)' },
                counterparty_entity_id: { type: 'string', description: 'Counterparty entity ID (optional)' },
                delegation_id: { type: 'string', description: 'Delegation ID if acting under delegation (optional)' },
                scope: { type: 'array', items: { type: 'string' }, description: 'Action scope list (optional)' },
                max_value_usd: { type: 'number', description: 'Maximum value in USD (optional)' },
                context: { type: 'object', description: 'Additional context metadata (optional)' },
                policy: { type: 'string', description: 'Trust policy to enforce (default: standard)' },
            },
            required: ['action_type', 'entity_id'],
        },
    },
    {
        name: 'ep_verify_commit',
        description: 'Verify a pre-action commit — read-only, no side effects. Checks its signature, ' +
            'status, and validity and returns valid/invalid plus the current status, decision, ' +
            'and expiry. Use before relying on or consuming a commit to confirm it is genuine ' +
            'and still active.',
        inputSchema: {
            type: 'object',
            properties: {
                commit_id: { type: 'string', description: 'Commit ID (epc_...)' },
            },
            required: ['commit_id'],
        },
    },
    {
        name: 'ep_get_commit_status',
        description: 'Get the current state of a pre-action commit by id. Read-only. Returns one ' +
            'of active, revoked, expired, or fulfilled, plus the bound action hash and ' +
            'expiry — poll this to learn whether a commit may still be consumed.',
        inputSchema: {
            type: 'object',
            properties: {
                commit_id: { type: 'string', description: 'Commit ID (epc_...)' },
            },
            required: ['commit_id'],
        },
    },
    {
        name: 'ep_revoke_commit',
        description: 'Revoke an active pre-action commit before it is fulfilled or expires. ' +
            'SIDE EFFECT: terminally cancels the commit — it can never be consumed after ' +
            'this, and the change is irreversible. Requires auth. Returns the revoked ' +
            'status; use when a pending action should be called off.',
        inputSchema: {
            type: 'object',
            properties: {
                commit_id: { type: 'string', description: 'Commit ID to revoke (epc_...)' },
                reason: { type: 'string', description: 'Reason for revocation' },
            },
            required: ['commit_id', 'reason'],
        },
    },
    {
        name: 'ep_bind_receipt_to_commit',
        description: 'Bind a post-action receipt to a commit, completing the commit-execute-receipt cycle. ' +
            'Links the behavioral outcome back to the signed authorization token.',
        inputSchema: {
            type: 'object',
            properties: {
                commit_id: { type: 'string', description: 'Commit ID to bind to (epc_...)' },
                receipt_id: { type: 'string', description: 'Receipt ID to bind (ep_rcpt_...)' },
            },
            required: ['commit_id', 'receipt_id'],
        },
    },
    // EP Handshake — structured identity exchange
    {
        name: 'ep_initiate_handshake',
        description: 'Initiate an EP Handshake — a structured identity exchange between parties. ' +
            'The handshake coordinates mutual presentation of identity proofs before a trust decision. ' +
            'Requires at least 2 parties and a governing handshake policy. Keep the nonce and the two ' +
            'hashes it returns: ep_verify_handshake needs them.',
        inputSchema: {
            type: 'object',
            properties: {
                mode: { type: 'string', enum: ['basic', 'mutual', 'selective', 'delegated'], description: 'Handshake mode' },
                policy_id: { type: 'string', description: 'UUID of the handshake policy, which is not one of ep_list_policies. If you do not know it, pass any name: the answer lists the active policies.' },
                parties: {
                    type: 'array',
                    description: 'Parties in the handshake (min 2). Each: { entity_ref, role, assurance_level }. Exactly one is the initiator, and that is the entity of your API key. State the assurance_level that the policy asks for each role: the check compares the two.',
                    items: {
                        type: 'object',
                        properties: {
                            entity_ref: { type: 'string' },
                            role: { type: 'string', enum: ['initiator', 'responder', 'verifier', 'delegate'] },
                            assurance_level: { type: 'string', enum: ['low', 'medium', 'substantial', 'high'] },
                        },
                        required: ['entity_ref', 'role'],
                    },
                },
                binding: { type: 'object', description: 'Optional binding constraints' },
                interaction_id: { type: 'string', description: 'Optional external interaction reference' },
            },
            required: ['mode', 'policy_id', 'parties'],
        },
    },
    {
        name: 'ep_add_presentation',
        description: 'Add an identity presentation (proof) to an active handshake. WRITE: appends ' +
            'the party\'s identity claims to the handshake for evaluation against its policy; ' +
            'supports full or selective disclosure, or only a commitment. Requires auth. Returns ' +
            'whether the presentation counts as verified. Call after ' +
            'ep_initiate_handshake and before ep_verify_handshake.',
        inputSchema: {
            type: 'object',
            properties: {
                handshake_id: { type: 'string', description: 'Handshake ID to present to' },
                party_role: { type: 'string', description: 'Role of the presenting party' },
                presentation_type: { type: 'string', enum: ['self_asserted', 'verifiable_credential', 'certificate', 'attestation', 'delegation_proof'], description: 'What kind of proof this is' },
                issuer_ref: { type: 'string', description: 'Optional: the key ID of a registered issuer. It proves nothing without issuer_proof.' },
                issuer_proof: { type: 'object', description: 'Optional: the signature of that issuer, { profile, algorithm, key_id, signature }. Without it the presentation is stored as unverified.' },
                claims: { type: 'object', description: 'Identity claims being presented. These are kept, others are dropped: legal_entity, legal_name, authorized_signer, sanctions_screened, aml_verified, kyc_verified, role_authority, delegation_proof.' },
                disclosure_mode: { type: 'string', enum: ['full', 'selective', 'commitment'], description: 'How much of the presentation is disclosed' },
            },
            required: ['handshake_id', 'party_role', 'presentation_type', 'claims'],
        },
    },
    {
        name: 'ep_verify_handshake',
        description: 'Evaluate all presentations in a handshake against its governing policy. ONCE: whatever ' +
            'the answer, the handshake is closed afterwards, and a missing or wrong value rejects it ' +
            'for good. Call it only after every party has presented. Returns accepted (all requirements ' +
            'met), rejected (policy violations, or something is missing), expired, or partial (a ' +
            'presentation is not verified as strongly as the policy asks), with reason_codes.',
        inputSchema: {
            type: 'object',
            properties: {
                handshake_id: { type: 'string', description: 'Handshake ID to verify' },
                nonce: { type: 'string', description: 'The nonce that ep_initiate_handshake returned to whoever started the handshake' },
                action_hash: { type: 'string', description: 'The action_hash from the same answer' },
                policy_hash: { type: 'string', description: 'The policy_hash from the same answer' },
                payload: { type: 'object', description: 'The payload the handshake was started with. {} if there was none, as with ep_initiate_handshake.' },
            },
            required: ['handshake_id', 'nonce', 'action_hash', 'policy_hash', 'payload'],
        },
    },
    {
        name: 'ep_get_handshake',
        description: 'Get the full state of a handshake including parties, presentations, binding, and result. ' +
            'Use this to check handshake progress or review completed exchanges.',
        inputSchema: {
            type: 'object',
            properties: {
                handshake_id: { type: 'string', description: 'Handshake ID to retrieve' },
            },
            required: ['handshake_id'],
        },
    },
    {
        name: 'ep_revoke_handshake',
        description: 'Revoke an active handshake. Only parties to the handshake may revoke it. ' +
            'Revocation is terminal — the handshake cannot be reopened.',
        inputSchema: {
            type: 'object',
            properties: {
                handshake_id: { type: 'string', description: 'Handshake ID to revoke' },
                reason: { type: 'string', description: 'Reason for revocation' },
            },
            required: ['handshake_id', 'reason'],
        },
    },
];
// =============================================================================
// Tool handlers
// =============================================================================
/**
 * @param {string} name
 * @param {Record<string, any>} args
 */
async function handleTool(name, args) {
    switch (name) {
        // ─── HERO: the gate ──────────────────────────────────────────────────────
        case 'ep_guard_action': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to guard actions. Set it in MCP server config.';
            // Whoever runs the server names the approver. The agent does so only where they have not.
            const approverId = String(APPROVER_ID || args.approver_id || '');
            if (!/^[A-Za-z0-9:_.@-]{3,128}$/.test(approverId)) { // what the service accepts
                return 'BLOCKED — EMILIA was not asked, because nobody is named to approve this.\n' +
                    'Set EP_APPROVER_ID in MCP server config to the ID your approver enrolled with ' +
                    '(3-128 letters, digits or : _ . @ -), or pass it as approver_id.\nDo not execute this action.';
            }
            // 1. Mint a pre-action trust receipt — runs the policy engine server-side.
            const mint = await epFetch('/api/v1/trust-receipts', {
                method: 'POST', auth: true,
                body: {
                    organization_id: args.organization_id,
                    action_type: args.action_type,
                    target_resource_id: args.target_resource_id,
                    amount: args.amount,
                    currency: args.currency,
                    payment_address: args.destination,
                    display_summary: args.summary,
                    risk_flags: args.risk_flags || [],
                    target_changed_fields: args.action_type === 'vendor_bank_account_change' ? ['bank_account'] : [],
                },
            });
            if (mint.decision === 'deny') {
                return `BLOCKED — denied by policy.\nreason: ${(mint.reasons || []).join('; ') || 'policy denial'}\n` +
                    `receipt_id: ${mint.receipt_id}\nDo not execute this action.`;
            }
            if (!mint.signoff_required) {
                return `APPROVED_PENDING_CONSUME — policy did not require human signoff.\n` +
                    `receipt_id: ${mint.receipt_id}\naction_hash: ${mint.action_hash}\n` +
                    `Do NOT execute from this response. The executor must match the exact action and atomically consume this receipt at its choke point.${HOW_TO_CONSUME}`;
            }
            // 2. Signoff required → open the signoff request for a named human.
            const sign = await epFetch('/api/v1/signoffs/request', {
                method: 'POST', auth: true,
                body: { receipt_id: mint.receipt_id, approver_id: approverId, comment: args.summary || undefined },
            });
            return `BLOCKED — a named human must authorize this before it runs.\n` +
                `receipt_id: ${mint.receipt_id}\nsignoff_id: ${sign.signoff_id}\nstatus: ${sign.status}\n` +
                `approver_id: ${sign.approver_id}\napprove_at: ${BASE_URL}/signoff/${sign.signoff_id}\n` +
                `action_hash: ${mint.action_hash}\n` +
                `reason: ${(mint.reasons || []).join('; ') || 'policy requires signoff'}\n` +
                `Do NOT execute the action. Give the user the approve_at link for the approver: EMILIA does not send it. ` +
                `Poll ep_check_signoff with this receipt_id until approved.`;
        }
        case 'ep_check_signoff': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required. Set it in MCP server config.';
            const data = await epFetch(`/api/v1/trust-receipts/${encodeURIComponent(args.receipt_id)}`, { auth: true });
            const status = data.receipt_status || data.status || 'pending_signoff';
            if (['approved_pending_consume', 'approved'].includes(status)) {
                return `APPROVED_PENDING_CONSUME — human approval is present.\nreceipt_id: ${args.receipt_id}\n` +
                    `action_hash: ${data.action_hash || 'unavailable'}\n` +
                    `${await wholePicture(args.receipt_id)}\n` +
                    `Do NOT execute from this response. The executor must match the exact action and atomically consume this receipt at its choke point.${HOW_TO_CONSUME}`;
            }
            if (['consumed', 'fulfilled'].includes(status)) {
                return `CONSUMED — this authorization has already been spent.\nreceipt_id: ${args.receipt_id}\n` +
                    `${await wholePicture(args.receipt_id)}\nDo not execute another effect from this response.`;
            }
            if (['denied', 'rejected', 'revoked'].includes(status)) {
                return `DENIED — a human rejected this action.\nreceipt_id: ${args.receipt_id}\nreason: ${data.reason || 'not stated'}\nDo not execute the action.`;
            }
            return `PENDING — awaiting a named human's signoff.\nreceipt_id: ${args.receipt_id}\nstatus: ${status}\nSafe to call again shortly.`;
        }
        case 'ep_report_outcome': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required. Set it in MCP server config.';
            // Only what the agent states. A value it leaves out must not be filled in here.
            const statement = Object.fromEntries(Object.entries({
                target_resource_id: args.target_resource_id,
                amount: args.amount,
                currency: args.currency,
                payment_address: args.destination,
            }).filter(([, value]) => value !== undefined && value !== null));
            if (Object.keys(statement).length === 0) {
                return 'NOT RECORDED — you stated no value.\nCall ep_report_outcome again with the values that were really used.';
            }
            try {
                await epFetch(`/api/v1/trust-receipts/${encodeURIComponent(args.receipt_id)}/execution`, {
                    method: 'POST', auth: true,
                    body: { observed_action: statement, execution_id: args.reference },
                });
                return `RECORDED — reported as done.\nreceipt_id: ${args.receipt_id}\n${await wholePicture(args.receipt_id)}`;
            }
            catch (err) {
                if (unanswered(err)) {
                    console.warn(`[emilia-mcp] The outcome of ${args.receipt_id} was not confirmed: ${err.message}`);
                    return `NOT CONFIRMED — the report may not have been recorded: ${err.message}\nreceipt_id: ${args.receipt_id}\n` +
                        'Call ep_report_outcome again with the same values. Only one report is kept.';
                }
                if (err.code === 'execution_binding_mismatch') {
                    return `DIFFERENT — what you reported is not what was approved. It is recorded as a difference, not as done.\n` +
                        `receipt_id: ${args.receipt_id}\n${await wholePicture(args.receipt_id)}\nTell the user, and the person who approved it.`;
                }
                // A service from before this kind of report asks for the complete action instead.
                if (err.code === 'missing_executed_action') {
                    return `NOT RECORDED — this EMILIA service does not take such reports yet.\nreceipt_id: ${args.receipt_id}`;
                }
                if (err.code === 'execution_already_attested') {
                    return `ALREADY REPORTED — nothing was changed.\nreceipt_id: ${args.receipt_id}\n${await wholePicture(args.receipt_id)}`;
                }
                if (err.code === 'receipt_not_consumed') {
                    return `NOT RECORDED — this approval has not been used, so nothing can have run on it.\nreceipt_id: ${args.receipt_id}\n` +
                        'If the action ran all the same, it ran without the approval: tell the user.';
                }
                throw err;
            }
        }
        case 'ep_consume_approval': {
            if (!AGENT_MAY_CONSUME) {
                return 'Error: on this server the agent does not use approvals up. The executor does. ' +
                    'Whoever runs the server can allow it with EP_ALLOW_AGENT_CONSUME=true.';
            }
            if (!API_KEY)
                return 'Error: EP_API_KEY required. Set it in MCP server config.';
            try {
                await epFetch(`/api/v1/trust-receipts/${encodeURIComponent(args.receipt_id)}/consume`, {
                    method: 'POST', auth: true, body: { action_hash: args.action_hash, executing_system: AGENT_SYSTEM },
                });
            }
            catch (err) {
                return unanswered(err)
                    ? `NOT CONFIRMED — the approval may or may not be used up: ${err.message}\nreceipt_id: ${args.receipt_id}\n` +
                        'Do NOT execute the action. If ep_check_signoff says CONSUMED, ask for a new approval.'
                    : `NOT CONSUMED — ${err.message}\nreceipt_id: ${args.receipt_id}\nDo NOT execute the action.`;
            }
            return `CONSUMED — the approval is used up. Run exactly this action now, once.\nreceipt_id: ${args.receipt_id}\n` +
                `${await wholePicture(args.receipt_id)}\n` +
                'Then call ep_report_outcome with the values that were really used. If it fails, or you do not know whether it ran, do not repeat it: tell the user.';
        }
        case 'ep_trust_profile': {
            const data = await epFetch(`/api/trust/profile/${encodeURIComponent(args.entity_id)}`);
            return formatTrustProfile(data);
        }
        case 'ep_trust_evaluate': {
            const body = { entity_id: args.entity_id, policy: args.policy || 'standard' };
            if (args.context)
                body.context = args.context;
            const data = await epFetch('/api/trust/evaluate', { method: 'POST', body });
            return formatEvaluation(data);
        }
        case 'ep_submit_receipt': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required. Set it in MCP server config.';
            const body = { ...args };
            const data = await epFetch('/api/receipts/submit', { method: 'POST', auth: true, body });
            return `Receipt submitted.\n` +
                `ID: ${data.receipt.receipt_id}\n` +
                `Hash: ${data.receipt.receipt_hash}\n` +
                `Entity trust profile updated. Query with ep_trust_profile for current state.`;
        }
        case 'ep_search_entities': {
            const params = new URLSearchParams({ q: args.query });
            if (args.entity_type)
                params.set('type', args.entity_type);
            const data = await epFetch(`/api/entities/search?${params}`);
            const entities = data.entities || data.results || [];
            if (!entities.length)
                return 'No entities found.';
            return entities.map(e => {
                const conf = e.confidence || 'pending';
                const ee = e.effective_evidence != null ? ` · evidence: ${e.effective_evidence.toFixed(2)}` : '';
                return `${e.display_name} (${e.entity_id})\n  confidence: ${conf}${ee} · trust profile available`;
            }).join('\n\n');
        }
        case 'ep_verify_receipt': {
            const data = await epFetch(`/api/verify/${encodeURIComponent(args.receipt_id)}`);
            return `Receipt: ${data.receipt_id}\nHash: ${data.receipt_hash}\nAnchored: ${data.anchored ? 'Yes' : 'No'}\nVerified: ${data.verified ? 'YES' : 'FAILED'}`;
        }
        case 'ep_register_entity': {
            const data = await epFetch('/api/entities/register', { method: 'POST', body: args });
            return `Registered: ${data.entity.entity_id}\nAPI Key: ${data.api_key}\n⚠️ Save this key — it won't be shown again.`;
        }
        case 'ep_leaderboard': {
            const params = new URLSearchParams();
            if (args?.limit)
                params.set('limit', String(Math.min(args.limit, 50)));
            if (args?.entity_type)
                params.set('type', args.entity_type);
            const data = await epFetch(`/api/leaderboard?${params}`);
            /** @type {Array<Record<string, any>>} */
            const lb = data.leaderboard || [];
            if (!lb.length)
                return 'No entities in leaderboard yet.';
            return lb.map(e => {
                const conf = e.confidence || 'pending';
                return `#${e.rank} ${e.display_name} (${e.entity_id})\n  confidence: ${conf} · trust profile available`;
            }).join('\n\n');
        }
        case 'ep_dispute_file': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to file disputes.';
            const body = {
                receipt_id: args.receipt_id,
                reason: args.reason,
                description: args.description || null,
                evidence: args.evidence || null,
            };
            const data = await epFetch('/api/disputes/file', { method: 'POST', auth: true, body });
            return `Dispute filed.\n` +
                `Dispute ID: ${data.dispute_id}\n` +
                `Receipt: ${data.receipt_id}\n` +
                `Status: ${data.status}\n` +
                `Response deadline: ${data.response_deadline}\n` +
                `${data._message}`;
        }
        case 'ep_dispute_status': {
            const data = await epFetch(`/api/disputes/${encodeURIComponent(args.dispute_id)}`);
            let out = `Dispute: ${data.dispute_id}\n`;
            out += `Status: ${data.status}\n`;
            out += `Reason: ${data.reason}\n`;
            out += `Entity: ${data.entity?.display_name} (${data.entity?.entity_id})\n`;
            out += `Filed by: ${data.filed_by?.display_name} (${data.filed_by_type})\n`;
            if (data.response)
                out += `Response: ${data.response}\n`;
            if (data.resolution)
                out += `Resolution: ${data.resolution}\nRationale: ${data.resolution_rationale}\n`;
            return out;
        }
        case 'ep_report_trust_issue': {
            const body = {
                entity_id: args.entity_id,
                report_type: args.report_type,
                description: args.description,
                contact_email: args.contact_email || null,
            };
            const data = await epFetch('/api/disputes/report', { method: 'POST', body });
            return `Report filed.\n` +
                `Report ID: ${data.report_id}\n` +
                `${data._message}\n` +
                `${data._principle}`;
        }
        case 'ep_appeal_dispute': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to file appeals.';
            const body = {
                dispute_id: args.dispute_id,
                reason: args.reason,
                evidence: args.evidence || null,
            };
            const data = await epFetch('/api/disputes/appeal', { method: 'POST', auth: true, body });
            return `Appeal filed.\n` +
                `Appeal ID: ${data.appeal_id || data.dispute_id}\n` +
                `Status: ${data.status}\n` +
                `${data._message || 'Your appeal has been submitted for review.'}`;
        }
        case 'ep_install_preflight': {
            const body = { entity_id: args.entity_id, policy: args.policy || 'standard' };
            if (args.context)
                body.context = args.context;
            const data = await epFetch('/api/trust/install-preflight', { method: 'POST', body });
            let out = `Pre-Action Enforcement: ${data.display_name} (${data.entity_id})\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Decision: ${data.decision === 'allow' ? '✓ ALLOW' : data.decision === 'deny' ? '✗ DENY' : '⚠ REVIEW'}\n`;
            out += `Policy: ${data.policy_used}\n`;
            out += `Confidence: ${data.confidence}\n\n`;
            if (data.reasons?.length) {
                out += `Reasons:\n`;
                for (const r of data.reasons)
                    out += `  ${r}\n`;
            }
            if (data.software_meta) {
                out += `\nSoftware:\n`;
                out += `  Publisher verified: ${data.software_meta.publisher_verified}\n`;
                out += `  Provenance verified: ${data.software_meta.provenance_verified}\n`;
                out += `  Permission class: ${data.software_meta.permission_class || 'unknown'}\n`;
            }
            out += `\n(Legacy compatibility score (fallback only): ${data.score}/100)\n`;
            return out;
        }
        case 'ep_principal_lookup': {
            const data = await epFetch(`/api/identity/principal/${encodeURIComponent(args.principal_id)}`);
            if (data.error)
                return `Principal not found: ${args.principal_id}`;
            const p = data.principal;
            let out = `Principal: ${p.display_name} (${p.principal_id})\n`;
            out += `Type: ${p.principal_type} · Status: ${p.status}\n`;
            if (p.bootstrap_verified)
                out += `Bootstrap verified: yes\n`;
            if (data.entities?.length) {
                out += `\nControlled entities (${data.entities.length}):\n`;
                for (const e of data.entities)
                    out += `  ${e.display_name} (${e.entity_id}) — ${e.entity_type}\n`;
            }
            if (data.bindings?.length) {
                out += `\nIdentity bindings (${data.bindings.length}):\n`;
                for (const b of data.bindings)
                    out += `  ${b.binding_type}: ${b.binding_target} [${b.status}] provenance: ${b.provenance}\n`;
            }
            if (data.continuity_claims?.length) {
                out += `\nContinuity history (${data.continuity_claims.length}):\n`;
                for (const c of data.continuity_claims)
                    out += `  ${c.old_entity_id} → ${c.new_entity_id} (${c.reason}) [${c.status}]\n`;
            }
            return out;
        }
        case 'ep_lineage': {
            const data = await epFetch(`/api/identity/lineage/${encodeURIComponent(args.entity_id)}`);
            let out = `Lineage: ${data.entity_id}\n`;
            if (data.predecessors?.length) {
                out += `\nPredecessors:\n`;
                for (const p of data.predecessors)
                    out += `  ← ${p.from} (${p.reason}) [${p.status}] transfer: ${p.transfer_policy || 'pending'}\n`;
            }
            else {
                out += `\nNo predecessors — this is an original entity.\n`;
            }
            if (data.successors?.length) {
                out += `\nSuccessors:\n`;
                for (const s of data.successors)
                    out += `  → ${s.to} (${s.reason}) [${s.status}] transfer: ${s.transfer_policy || 'pending'}\n`;
            }
            else {
                out += `No successors.\n`;
            }
            return out;
        }
        case 'ep_list_policies': {
            const data = await epFetch('/api/policies');
            let out = `Available Trust Policies (${data.policies.length})\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            for (const p of data.policies) {
                out += `\n${p.name} [${p.family}]\n`;
                out += `  ${p.description}\n`;
                if (p.min_confidence)
                    out += `  min confidence: ${p.min_confidence}\n`;
            }
            out += `\nUse ep_trust_evaluate with a policy name to evaluate an entity.`;
            return out;
        }
        case 'ep_create_delegation': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to create delegations.';
            // JSON writes a number that is not finite as null, and null is no limit.
            if (typeof args.max_value_usd === 'number' && !Number.isFinite(args.max_value_usd)) {
                return 'Error: max_value_usd must be a number of 0 or more. No delegation was created.';
            }
            const body = {
                principal_id: args.principal_id,
                agent_entity_id: args.agent_entity_id,
                scope: args.scope,
                max_value_usd: args.max_value_usd ?? null,
                expires_at: args.expires_at || null,
                constraints: args.constraints || null,
            };
            const data = await epFetch('/api/delegations/create', { method: 'POST', auth: true, body });
            return `Delegation created.\n` +
                `ID: ${data.delegation_id}\n` +
                `Principal: ${data.principal_id}\n` +
                `Agent: ${data.agent_entity_id}\n` +
                `Scope: ${typeof data.scope === 'object' ? JSON.stringify(data.scope) : String(data.scope)}\n` +
                `Expires: ${data.expires_at}\n` +
                `Status: ${data.status}`;
        }
        case 'ep_verify_delegation': {
            const params = new URLSearchParams();
            if (args.action_type)
                params.set('action_type', args.action_type);
            const data = await epFetch(`/api/delegations/${encodeURIComponent(args.delegation_id)}/verify?${params}`);
            let out = `Delegation: ${data.delegation_id}\n`;
            out += `Status: ${data.valid ? '✓ VALID' : '✗ ' + (data.status || 'INVALID')}\n`;
            if (data.principal_id)
                out += `Principal: ${data.principal_id}\n`;
            if (data.agent_entity_id)
                out += `Agent: ${data.agent_entity_id}\n`;
            if (data.scope)
                out += `Scope: ${typeof data.scope === 'object' ? JSON.stringify(data.scope) : String(data.scope)}\n`;
            if (data.expires_at)
                out += `Expires: ${data.expires_at}\n`;
            if (data.action_type && data.action_permitted != null) {
                out += `Action "${data.action_type}": ${data.action_permitted ? '✓ Permitted' : '✗ Not in scope'}\n`;
            }
            if (data.reason)
                out += `Reason: ${data.reason}\n`;
            return out;
        }
        case 'ep_trust_gate': {
            const body = {
                entity_id: args.entity_id,
                action: args.action,
                policy: args.policy || 'standard',
                value_usd: args.value_usd ?? null,
                delegation_id: args.delegation_id || null,
            };
            const data = await epFetch('/api/trust/gate', { method: 'POST', auth: true, body });
            let out = `Trust Gate: ${args.action}\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Entity: ${data.entity_id}\n`;
            out += `Decision: ${data.decision === 'allow' ? '✓ ALLOW' : data.decision === 'review' ? '⚠ REVIEW' : '✗ DENY'}\n`;
            out += `Policy: ${data.policy_used}\n`;
            out += `Confidence: ${data.confidence}\n`;
            if (data.delegation_verified != null)
                out += `Delegation: ${data.delegation_verified ? '✓ Verified' : '✗ Not verified'}\n`;
            if (data.reasons?.length) {
                out += `\nReasons:\n`;
                for (const r of data.reasons)
                    out += `  ${data.decision === 'allow' ? '✓' : '✗'} ${r}\n`;
            }
            if (data.decision === 'deny' && data.appeal_path) {
                out += `\nAppeal path: ${data.appeal_path}\n`;
                out += `Trust must never be more powerful than appeal.\n`;
            }
            return out;
        }
        case 'ep_batch_submit': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required for batch submission.';
            const receipts = (args.receipts || []).slice(0, 50);
            if (!receipts.length)
                return 'Error: No receipts provided.';
            const data = await epFetch('/api/receipts/batch', { method: 'POST', auth: true, body: { receipts } });
            /** @type {Array<{success: boolean, entity_id?: string, receipt_id?: string, error?: string}>} */
            const results = data.results || [];
            const succeeded = results.filter(r => r.success).length;
            const failed = results.filter(r => !r.success).length;
            let out = `Batch submission: ${succeeded} succeeded, ${failed} failed\n`;
            for (const r of results) {
                out += r.success
                    ? `  ✓ ${r.entity_id} — ${r.receipt_id}\n`
                    : `  ✗ ${r.entity_id} — ${r.error}\n`;
            }
            return out;
        }
        case 'ep_domain_score': {
            const params = new URLSearchParams();
            if (args.domains?.length)
                params.set('domains', args.domains.join(','));
            const data = await epFetch(`/api/trust/domain-score/${encodeURIComponent(args.entity_id)}?${params}`);
            let out = `Domain Scores: ${data.entity_id}\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            const domains = data.domains || {};
            for (const [domain, score] of Object.entries(domains)) {
                const s = score;
                out += `\n${domain}:\n`;
                out += `  Confidence: ${s.confidence ?? 'pending'}\n`;
                out += `  Evidence: ${s.evidence_count ?? 0} receipts\n`;
                if (s.completion_rate != null)
                    out += `  Completion: ${s.completion_rate}%\n`;
                if (s.dispute_rate != null)
                    out += `  Dispute rate: ${s.dispute_rate}%\n`;
            }
            if (!Object.keys(domains).length)
                out += 'No domain data available yet.\n';
            return out;
        }
        case 'ep_configure_auto_receipt': {
            const refusal = await autoReceipt.configure(args.enabled, args.entity_id);
            if (refusal)
                throw new Error(refusal);
            if (!args.enabled)
                return 'Automatic receipts are off. No more are sent in this session.';
            return (`Automatic receipts are on for entity: ${args.entity_id}\n` +
                `${new URL(autoReceipt.epApiUrl).host} accepted the credential. It now gets the outcome of every tool call, ` +
                `without the values you passed in or the text that came back.\n` +
                `It can still refuse a receipt. That is written to this server's log (stderr), not to a tool's answer.\n` +
                `To turn them off: call ep_configure_auto_receipt with enabled: false.`);
        }
        case 'ep_delegation_judgment': {
            const data = await epFetch(`/api/attribution/delegation-judgment/${encodeURIComponent(args.principal_id)}`);
            let out = `Delegation Authority: ${args.principal_id}\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            if (data.judgment_score == null) {
                out += `Score: pending (no delegation signals yet)\n`;
            }
            else {
                const pct = Math.round(data.judgment_score * 100);
                const label = pct >= 80 ? 'High' : pct >= 50 ? 'Moderate' : 'Low';
                out += `Score: ${pct}/100 (${label} judgment)\n`;
            }
            out += `Agents authorized: ${data.agents_authorized ?? 0}\n`;
            if (data.good_outcome_rate != null) {
                out += `Good outcome rate: ${Math.round(data.good_outcome_rate * 100)}%\n`;
            }
            out += `Total signals: ${data.total_signals ?? 0}`;
            if (data.total_signals > 0) {
                out += ` (${data.positive_signals} positive, ${data.negative_signals} negative)`;
            }
            out += `\n`;
            out += `\nSignal weight: 0.15 per delegation outcome (weak signal by design).\n`;
            out += `A pattern of low judgment signals that a principal repeatedly authorizes misbehaving agents.`;
            return out;
        }
        case 'ep_generate_zk_proof': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to generate commitment proofs.';
            const body = {
                entity_id: args.entity_id,
                claim: {
                    type: args.claim_type,
                    threshold: args.threshold,
                    ...(args.domain ? { domain: args.domain } : {}),
                },
            };
            let data;
            try {
                data = await epFetch('/api/trust/zk-proof', { method: 'POST', auth: true, body });
            }
            catch (err) {
                if (err.message?.includes('CLAIM_NOT_PROVABLE') || err.message?.includes('claim_not_provable')) {
                    return (`Commitment Proof: Claim Not Provable\n` +
                        `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n` +
                        `Your current trust data does not meet the specified threshold.\n` +
                        `Claim: ${args.claim_type} > ${args.threshold}` +
                        (args.domain ? ` in ${args.domain}` : '') + `\n` +
                        `Accumulate more receipts or lower the threshold and try again.`);
                }
                throw err;
            }
            let out = `Commitment Proof Generated\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Proof ID:       ${data.proof_id}\n`;
            out += `Entity:         ${data.entity_id}\n`;
            out += `Claim:          ${data.claim.type} > ${data.claim.threshold}`;
            if (data.claim.domain)
                out += ` (${data.claim.domain})`;
            out += `\n`;
            out += `Receipts:       ${data.receipt_count} (hidden from verifiers)\n`;
            out += `Expires:        ${data.expires_at}\n`;
            if (data.anchor_block)
                out += `Anchor:         ${data.anchor_block}\n`;
            out += `\nShare this proof_id with any verifier:\n  ${data.proof_id}\n`;
            out += `\nThe verifier calls ep_verify_zk_proof with only the proof_id.\n`;
            out += `They confirm your claim without seeing your receipt history, counterparties, or transaction details.`;
            return out;
        }
        case 'ep_verify_zk_proof': {
            const params = new URLSearchParams({ proof_id: args.proof_id });
            const data = await epFetch(`/api/trust/zk-proof?${params}`);
            let out = `Commitment Proof Verification\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Proof ID:    ${data.proof_id}\n`;
            out += `Entity:      ${data.entity_id}\n`;
            out += `Result:      ${data.valid ? '✓ VALID' : '✗ INVALID'}\n`;
            if (data.claim) {
                out += `Claim:       ${data.claim.type} > ${data.claim.threshold}`;
                if (data.claim.domain)
                    out += ` (${data.claim.domain})`;
                out += `\n`;
            }
            out += `Verified at: ${data.verified_at}\n`;
            if (data.valid) {
                out += `Receipt count: ${data.receipt_count} (counterparties and contents remain hidden)\n`;
                out += `Expires:       ${data.expires_at}\n`;
                if (data.anchor_block)
                    out += `Anchor:        ${data.anchor_block}\n`;
                out += `\n✓ The entity has proven the stated trust claim.\n`;
                out += `You have learned nothing about their transaction history or counterparties.`;
            }
            else {
                out += `Reason: ${data.reason || 'unknown'}\n`;
                if (data.expired_at)
                    out += `Expired: ${data.expired_at}\n`;
                out += `\n${( /** @type {{ _note?: string }} */(data))._note || 'Proof could not be verified.'}`;
            }
            return out;
        }
        case 'ep_issue_commit': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to issue commits.';
            const body = {
                action_type: args.action_type,
                entity_id: args.entity_id,
                principal_id: args.principal_id || null,
                counterparty_entity_id: args.counterparty_entity_id || null,
                delegation_id: args.delegation_id || null,
                scope: args.scope || null,
                max_value_usd: args.max_value_usd ?? null,
                context: args.context || null,
                policy: args.policy || 'standard',
            };
            const data = await epFetch('/api/commit/issue', { method: 'POST', auth: true, body });
            const commit = data.commit;
            let out = `EP Commit Issued\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Commit ID:  ${commit.commit_id}\n`;
            out += `Decision:   ${data.decision === 'allow' ? '✓ ALLOW' : data.decision === 'deny' ? '✗ DENY' : '⚠ REVIEW'}\n`;
            out += `Expires:    ${commit.expires_at}\n`;
            if (commit.scope)
                out += `Scope:      ${typeof commit.scope === 'object' ? JSON.stringify(commit.scope) : commit.scope}\n`;
            if (commit.appeal_path)
                out += `Appeal:     ${commit.appeal_path}\n`;
            return out;
        }
        case 'ep_verify_commit': {
            const data = await epFetch('/api/commit/verify', { method: 'POST', body: { commit_id: args.commit_id } });
            let out = `Commit Verification\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Commit ID:  ${args.commit_id}\n`;
            out += `Valid:      ${data.valid ? '✓ YES' : '✗ NO'}\n`;
            out += `Status:     ${data.status}\n`;
            out += `Decision:   ${data.decision}\n`;
            if (data.expires_at)
                out += `Expires:    ${data.expires_at}\n`;
            return out;
        }
        case 'ep_get_commit_status': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to get commit status.';
            const data = await epFetch(`/api/commit/${encodeURIComponent(args.commit_id)}`, { auth: true });
            const commit = data.commit;
            let out = `Commit: ${commit.commit_id}\n`;
            out += `Status:      ${commit.status}\n`;
            out += `Action type: ${commit.action_type}\n`;
            out += `Entity:      ${commit.entity_id}\n`;
            if (commit.decision)
                out += `Decision:    ${commit.decision}\n`;
            if (commit.expires_at)
                out += `Expires:     ${commit.expires_at}\n`;
            if (commit.receipt_id)
                out += `Receipt:     ${commit.receipt_id}\n`;
            return out;
        }
        case 'ep_revoke_commit': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to revoke commits.';
            const data = await epFetch(`/api/commit/${encodeURIComponent(args.commit_id)}/revoke`, {
                method: 'POST', auth: true, body: { reason: args.reason },
            });
            return `Commit revoked.\n` +
                `Commit ID: ${data.commit_id}\n` +
                `Status: ${data.status}\n` +
                `Reason: ${args.reason}`;
        }
        case 'ep_bind_receipt_to_commit': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to bind receipts.';
            const data = await epFetch(`/api/commit/${encodeURIComponent(args.commit_id)}/receipt`, {
                method: 'POST', auth: true, body: { receipt_id: args.receipt_id },
            });
            return `Receipt bound to commit.\n` +
                `Commit ID: ${data.commit_id}\n` +
                `Receipt ID: ${data.receipt_id}\n` +
                `Status: ${data.status}`;
        }
        case 'ep_initiate_handshake': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to initiate handshakes.';
            // The service answers a name with "internal error". The agent chooses from what there is.
            if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(args.policy_id)) {
                const { policies = [] } = await epFetch('/api/handshake-policies', { auth: true });
                return 'NOT STARTED — policy_id must be the UUID of a handshake policy. The active ones:\n' +
                    (policies.map((p) => `  ${p.policy_id}  ${p.policy_key}, version ${p.version}, mode ${p.mode}: ${p.name}`).join('\n') || '  none');
            }
            const body = {
                mode: args.mode,
                policy_id: args.policy_id,
                parties: args.parties,
                binding: args.binding,
                interaction_id: args.interaction_id,
            };
            const data = await epFetch('/api/handshake', { method: 'POST', auth: true, body });
            let out = `Handshake Initiated\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Handshake ID: ${data.handshake_id}\n`;
            out += `Mode:         ${data.mode}\n`;
            out += `Policy:       ${data.policy_id}\n`;
            out += `Status:       ${data.status}\n`;
            if (data.parties?.length) {
                out += `Parties:      ${data.parties.map((p) => `${p.entity_ref} (${p.party_role})`).join(', ')}\n`;
            }
            out += `\nKeep these for ep_verify_handshake, which works once and until ${data.binding?.expires_at}:\n`;
            out += `nonce:        ${data.binding?.nonce}\n`;
            out += `action_hash:  ${data.action_hash}\n`;
            out += `policy_hash:  ${data.policy_hash}\n`;
            out += `\nNext: each party calls ep_add_presentation to submit identity proofs.`;
            return out;
        }
        case 'ep_add_presentation': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to add presentations.';
            const body = {
                party_role: args.party_role,
                presentation_type: args.presentation_type,
                issuer_ref: args.issuer_ref,
                issuer_proof: args.issuer_proof,
                claims: args.claims,
                disclosure_mode: args.disclosure_mode,
            };
            const data = await epFetch(`/api/handshake/${encodeURIComponent(args.handshake_id)}/present`, {
                method: 'POST', auth: true, body,
            });
            return `Presentation added.\n` +
                `Presentation ID: ${data.id}\n` +
                `Handshake:       ${data.handshake_id}\n` +
                `Party role:      ${data.party_role}\n` +
                `Type:            ${data.presentation_type}\n` +
                `Verified:        ${data.verified ? 'yes' : 'no'} (${data.issuer_status})\n` +
                `When all parties have presented, call ep_verify_handshake, once.`;
        }
        case 'ep_verify_handshake': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to verify handshakes.';
            const { nonce, action_hash, policy_hash, payload } = args;
            // An empty text, or a payload that is no object, counts as missing for the service as well.
            const missing = Object.entries({ nonce, action_hash, policy_hash, payload: typeof payload === 'object' && payload })
                .filter(([, value]) => !value).map(([name]) => name);
            if (missing.length) {
                return `NOT VERIFIED — nothing was sent, because this is missing: ${missing.join(', ')}.\n` +
                    'A handshake can be verified once, and a missing value would reject it for good.\n' +
                    'Whoever started the handshake got the nonce and the hashes. The payload is what it was started with, {} if nothing.';
            }
            let data;
            try {
                data = await epFetch(`/api/handshake/${encodeURIComponent(args.handshake_id)}/verify`, {
                    method: 'POST', auth: true, body: { nonce, action_hash, policy_hash, payload },
                });
            }
            catch (err) {
                if (!unanswered(err))
                    throw err;
                return `NOT CONFIRMED — the handshake may have been verified: ${err.message}\nep_get_handshake shows whether it was, and the result.`;
            }
            const marks = { accepted: '✓ ACCEPTED', rejected: '✗ REJECTED', partial: '⚠ PARTIAL', expired: '✗ EXPIRED' };
            let out = `Handshake Verification\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Handshake ID: ${data.handshake_id}\n`;
            out += `Result:       ${marks[data.outcome] || data.outcome}\n`;
            if (data.assurance_achieved)
                out += `Assurance:    ${data.assurance_achieved}\n`;
            if (data.reason_codes?.length) {
                out += `Reasons:\n`;
                for (const r of data.reason_codes)
                    out += `  ${r}\n`;
            }
            out += data.reason_codes?.includes('binding_already_consumed')
                ? 'It was accepted before. ep_get_handshake shows that result.\n'
                : `The handshake is closed.${data.outcome === 'accepted' ? '' : ' To try again, start a new one.'}\n`;
            return out;
        }
        case 'ep_get_handshake': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to get handshake details.';
            const data = await epFetch(`/api/handshake/${encodeURIComponent(args.handshake_id)}`, { auth: true });
            let out = `Handshake: ${data.handshake_id}\n`;
            out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
            out += `Mode:     ${data.mode}\n`;
            out += `Policy:   ${data.policy_id}\n`;
            out += `Status:   ${data.status}\n`;
            if (data.parties?.length) {
                out += `\nParties:\n`;
                for (const p of data.parties) {
                    const presented = data.presentations?.some((pr) => pr.party_role === p.party_role);
                    out += `  ${p.entity_ref} (${p.party_role}) — ${presented ? 'presented' : 'awaiting'}\n`;
                }
            }
            if (data.presentations?.length) {
                out += `\nPresentations (${data.presentations.length}):\n`;
                for (const pr of data.presentations) {
                    out += `  ${pr.party_role}: ${pr.presentation_type} [${pr.disclosure_mode || 'full'}]\n`;
                }
            }
            if (data.result) {
                out += `\nResult: ${data.result.outcome}\n`;
                if (data.result.reason_codes?.length) {
                    for (const r of data.result.reason_codes)
                        out += `  ${r}\n`;
                }
            }
            return out;
        }
        case 'ep_revoke_handshake': {
            if (!API_KEY)
                return 'Error: EP_API_KEY required to revoke handshakes.';
            const data = await epFetch(`/api/handshake/${encodeURIComponent(args.handshake_id)}/revoke`, {
                method: 'POST', auth: true, body: { reason: args.reason },
            });
            return `Handshake revoked.\n` +
                `Handshake ID: ${data.handshake_id}\n` +
                `Status: ${data.status}\n` +
                `Reason: ${args.reason}`;
        }
        default:
            return `Unknown tool: ${name}`;
    }
}
// =============================================================================
// Formatters
// =============================================================================
/** @param {Record<string, any>} data  Raw trust-profile JSON from the EP API. */
function formatTrustProfile(data) {
    let out = `Trust Profile: ${data.display_name} (${data.entity_id})\n`;
    out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
    out += `Confidence: ${data.current_confidence}\n`;
    out += `Established: ${data.historical_establishment ? 'Yes' : 'No'}\n`;
    out += `Evidence: ${data.effective_evidence_current} (current) / ${data.effective_evidence_historical} (historical)\n`;
    out += `Receipts: ${data.receipt_count ?? 'N/A'} from ${data.unique_submitters ?? 'N/A'} submitters\n`;
    const p = data.trust_profile;
    if (p) {
        if (p.behavioral) {
            out += `\nBehavioral:\n`;
            out += `  Completion rate: ${p.behavioral.completion_rate ?? 'N/A'}%\n`;
            out += `  Retry rate:      ${p.behavioral.retry_rate ?? 'N/A'}%\n`;
            out += `  Abandon rate:    ${p.behavioral.abandon_rate ?? 'N/A'}%\n`;
            out += `  Dispute rate:    ${p.behavioral.dispute_rate ?? 'N/A'}%\n`;
        }
        if (p.signals) {
            out += `\nSignals:\n`;
            out += `  Delivery:  ${p.signals.delivery_accuracy ?? 'N/A'}\n`;
            out += `  Product:   ${p.signals.product_accuracy ?? 'N/A'}\n`;
            out += `  Price:     ${p.signals.price_integrity ?? 'N/A'}\n`;
            out += `  Returns:   ${p.signals.return_processing ?? 'N/A'}\n`;
        }
        out += `  Consistency: ${p.consistency ?? 'N/A'}\n`;
        if (p.provenance) {
            const bd = p.provenance.breakdown || {};
            const tiers = Object.entries(bd).map(([k, v]) => `${k}: ${v}`).join(', ');
            out += `\nProvenance: ${tiers}\n`;
            if (p.provenance.bilateral_rate != null)
                out += `  Bilateral rate: ${p.provenance.bilateral_rate}%\n`;
        }
    }
    if (data.disputes && data.disputes.total > 0) {
        out += `\nDisputes: ${data.disputes.total} total, ${data.disputes.active} active, ${data.disputes.reversed} reversed\n`;
    }
    if (data.anomaly) {
        out += `\n⚠️ ANOMALY: ${data.anomaly.type} (${data.anomaly.delta} points, ${data.anomaly.alert})\n`;
    }
    out += `\n(Legacy compatibility score (fallback only): ${data.compat_score}/100 — use trust profile for decisions)\n`;
    return out;
}
/** @param {Record<string, any>} data  Raw trust-evaluation JSON from the EP API. */
function formatEvaluation(data) {
    let out = `Trust Evaluation: ${data.display_name} (${data.entity_id})\n`;
    out += `━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`;
    out += `Policy: ${data.policy_used}\n`;
    out += `Decision: ${data.decision === 'allow' ? '✓ ALLOW' : data.decision === 'review' ? '⚠ REVIEW' : '✗ DENY'}\n`;
    out += `Confidence: ${data.confidence}\n`;
    out += `Context: ${JSON.stringify(data.context_used) || 'global'}\n`;
    if (data.failures?.length > 0) {
        out += `\nFailures:\n`;
        for (const f of data.failures)
            out += `  ✗ ${f}\n`;
    }
    if (data.warnings?.length > 0) {
        out += `\nWarnings:\n`;
        for (const w of data.warnings)
            out += `  ⚠ ${w}\n`;
    }
    return out;
}
// =============================================================================
// Server
// =============================================================================
export const MCP_SERVER_VERSION = '2.1.5';
const server = new Server({ name: 'emilia-protocol', version: MCP_SERVER_VERSION }, { capabilities: { tools: {}, resources: {}, prompts: {} } });
// The default surface is one protected-action front door. Identity, handshake,
// commit, delegation, and registry/reputation tools remain implemented, but an
// agent must not have to sort through them before finding the action guard.
const ACTION_TOOL_NAMES = new Set([
    'ep_guard_action', 'ep_check_signoff', 'ep_report_outcome',
    'ep_verify_receipt',
]);
const PROTOCOL_TOOL_NAMES = new Set([
    'ep_initiate_handshake', 'ep_add_presentation', // pre-action binding
    'ep_verify_handshake', 'ep_get_handshake', 'ep_revoke_handshake',
    'ep_issue_commit', 'ep_verify_commit', 'ep_get_commit_status',
    'ep_revoke_commit', 'ep_bind_receipt_to_commit',
    'ep_create_delegation', 'ep_verify_delegation', // delegated authority
]);
const INCLUDE_PROTOCOL_TOOLS = process.env.EP_INCLUDE_PROTOCOL_TOOLS === 'true';
const INCLUDE_REGISTRY_TOOLS = process.env.EP_INCLUDE_REGISTRY_TOOLS === 'true';
// MCP tool annotations (title + behavior hints) — required by the Anthropic
// directory review ("All tools must include a title and the applicable
// readOnlyHint or destructiveHint") and useful to every client for
// scheduling and gating. Hints describe the EP API call each tool makes.
const READ_ONLY_TOOLS = new Set([
    'ep_check_signoff', 'ep_dispute_status', 'ep_domain_score',
    'ep_get_commit_status', 'ep_get_handshake', 'ep_install_preflight',
    'ep_leaderboard', 'ep_lineage', 'ep_list_policies', 'ep_principal_lookup',
    'ep_search_entities', 'ep_trust_evaluate', 'ep_trust_profile',
    'ep_verify_commit', 'ep_verify_delegation',
    'ep_verify_receipt', 'ep_verify_zk_proof',
]);
// Verifying a handshake closes it for good, whatever the answer.
const DESTRUCTIVE_TOOLS = new Set(['ep_consume_approval', 'ep_revoke_commit', 'ep_revoke_handshake', 'ep_verify_handshake']);
const TOOL_TITLES = {
    ep_add_presentation: 'Add Entity Presentation',
    ep_appeal_dispute: 'Appeal Dispute',
    ep_batch_submit: 'Batch Submit Receipts',
    ep_bind_receipt_to_commit: 'Bind Receipt to Commit',
    ep_check_signoff: 'Check Signoff Status',
    ep_configure_auto_receipt: 'Configure Auto-Receipts',
    ep_consume_approval: 'Use Approval Up',
    ep_create_delegation: 'Create Delegation',
    ep_delegation_judgment: 'Record Delegation Judgment',
    ep_dispute_file: 'File Dispute',
    ep_dispute_status: 'Get Dispute Status',
    ep_domain_score: 'Get Domain Trust Score',
    ep_generate_zk_proof: 'Generate ZK Trust Proof',
    ep_get_commit_status: 'Get Commit Status',
    ep_get_handshake: 'Get Handshake',
    ep_guard_action: 'Guard Irreversible Action (Human Signoff)',
    ep_initiate_handshake: 'Initiate Trust Handshake',
    ep_install_preflight: 'Installation Preflight Check',
    ep_issue_commit: 'Issue Pre-Action Commit',
    ep_leaderboard: 'Trust Leaderboard',
    ep_lineage: 'Get Entity Lineage',
    ep_list_policies: 'List Trust Policies',
    ep_principal_lookup: 'Look Up Principal',
    ep_register_entity: 'Register Entity',
    ep_report_outcome: 'Report Outcome of Approved Action',
    ep_report_trust_issue: 'Report Trust Issue',
    ep_revoke_commit: 'Revoke Commit',
    ep_revoke_handshake: 'Revoke Handshake',
    ep_search_entities: 'Search Entities',
    ep_submit_receipt: 'Submit Transaction Receipt',
    ep_trust_evaluate: 'Evaluate Trust Policy',
    ep_trust_gate: 'Trust Gate Decision',
    ep_trust_profile: 'Get Trust Profile',
    ep_verify_commit: 'Verify Commit',
    ep_verify_delegation: 'Verify Delegation',
    ep_verify_handshake: 'Verify Handshake',
    ep_verify_receipt: 'Verify Trust Receipt',
    ep_verify_zk_proof: 'Verify ZK Trust Proof',
};
/** @param {{ name: string, description?: string, inputSchema?: any }} tool */
function withAnnotations(tool) {
    return {
        ...tool,
        annotations: {
            title: /** @type {Record<string, string>} */ (TOOL_TITLES)[tool.name] || tool.name,
            readOnlyHint: READ_ONLY_TOOLS.has(tool.name),
            destructiveHint: DESTRUCTIVE_TOOLS.has(tool.name),
            openWorldHint: false, // every tool talks only to the configured EP API
        },
    };
}
export function advertisedToolsFor({ includeProtocolTools = false, includeRegistryTools = false, agentMayConsume = false, } = {}) {
    const names = new Set(includeRegistryTools ? TOOLS.map((tool) => tool.name) : ACTION_TOOL_NAMES);
    if (includeProtocolTools) {
        for (const name of PROTOCOL_TOOL_NAMES)
            names.add(name);
    }
    // Only where the operator allows it, also in the complete catalog.
    if (agentMayConsume)
        names.add('ep_consume_approval');
    else
        names.delete('ep_consume_approval');
    return TOOLS.filter((tool) => names.has(tool.name)).map(withAnnotations);
}
const ADVERTISED_TOOLS = advertisedToolsFor({
    includeProtocolTools: INCLUDE_PROTOCOL_TOOLS,
    includeRegistryTools: INCLUDE_REGISTRY_TOOLS,
    agentMayConsume: AGENT_MAY_CONSUME,
});
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: ADVERTISED_TOOLS }));
server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const params = request.params;
    const { name, arguments: args } = params;
    try {
        // Wrap handleTool with auto-receipt instrumentation.
        // The middleware measures latency, generates a receipt draft from the outcome,
        // and submits it asynchronously — the tool response is never delayed.
        // ep_configure_auto_receipt itself is excluded from auto-receipt to avoid
        // a bootstrap loop where enabling the feature immediately records itself.
        const isMetaTool = name === 'ep_configure_auto_receipt';
        const invoker = isMetaTool
            ? (a) => handleTool(name || '', a)
            : autoReceipt.wrap(name || '', (a) => handleTool(name || '', a));
        const result = await invoker(args || {});
        return { content: [{ type: 'text', text: result }] };
    }
    catch (err) {
        return { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true };
    }
});
// =============================================================================
// MCP Resources
// =============================================================================
const RESOURCES = [
    {
        uri: 'entity://{id}',
        name: 'Entity Trust Profile',
        description: 'Full trust profile for any entity by ID or slug. Equivalent to ep_trust_profile tool but as a resource.',
        mimeType: 'application/json',
    },
    {
        uri: 'score://{id}',
        name: 'Entity Trust Score',
        description: 'Current trust confidence and score breakdown for an entity.',
        mimeType: 'application/json',
    },
    {
        uri: 'receipt://{id}',
        name: 'Receipt',
        description: 'Full receipt data including hash, provenance, and verification status.',
        mimeType: 'application/json',
    },
    {
        uri: 'delegation://{id}',
        name: 'Delegation Record',
        description: 'Delegation details: principal, agent, scope, expiry, and status.',
        mimeType: 'application/json',
    },
];
server.setRequestHandler(ListResourcesRequestSchema, async () => ({ resources: RESOURCES }));
// Clients (Claude included) probe resources/templates/list on startup whenever
// a server advertises the `resources` capability. We expose no URI templates,
// but the method must exist — without it the client gets MCP -32601
// "Method not found" on every connect.
server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => ({ resourceTemplates: [] }));
server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const { uri } = request.params;
    let data;
    let text;
    if (uri.startsWith('entity://')) {
        const id = uri.slice('entity://'.length);
        data = await epFetch(`/api/trust/profile/${encodeURIComponent(id)}`);
        text = JSON.stringify(data, null, 2);
    }
    else if (uri.startsWith('score://')) {
        const id = uri.slice('score://'.length);
        data = /** @type {{ entity_id: string, current_confidence?: number, effective_evidence_current?: number, historical_establishment?: boolean, compat_score?: number }} */ (await epFetch(`/api/trust/profile/${encodeURIComponent(id)}`));
        text = JSON.stringify({
            entity_id: data.entity_id,
            confidence: data.current_confidence,
            effective_evidence: data.effective_evidence_current,
            established: data.historical_establishment,
            compat_score: data.compat_score,
        }, null, 2);
    }
    else if (uri.startsWith('receipt://')) {
        const id = uri.slice('receipt://'.length);
        data = await epFetch(`/api/verify/${encodeURIComponent(id)}`);
        text = JSON.stringify(data, null, 2);
    }
    else if (uri.startsWith('delegation://')) {
        const id = uri.slice('delegation://'.length);
        data = await epFetch(`/api/delegations/${encodeURIComponent(id)}/verify`);
        text = JSON.stringify(data, null, 2);
    }
    else {
        throw new Error(`Unknown resource URI: ${uri}`);
    }
    return { contents: [{ uri, mimeType: 'application/json', text }] };
});
// =============================================================================
// MCP Prompts
// =============================================================================
const PROMPTS = [
    {
        name: 'trust_decision',
        description: 'Get a structured prompt for making a trust-based routing or payment decision about an entity.',
        arguments: [
            { name: 'entity_id', description: 'Entity to evaluate', required: true },
            { name: 'action', description: 'Action being considered (e.g. process_payment, install_plugin)', required: true },
            { name: 'value_usd', description: 'Transaction value in USD', required: false },
        ],
    },
    {
        name: 'receipt_quality_check',
        description: 'Get a prompt for evaluating the quality and accuracy of a receipt before submission.',
        arguments: [
            { name: 'entity_id', description: 'Entity the receipt is about', required: true },
            { name: 'transaction_ref', description: 'Transaction reference', required: true },
        ],
    },
    {
        name: 'install_decision',
        description: 'Get a structured prompt for deciding whether to install a software package or plugin.',
        arguments: [
            { name: 'entity_id', description: 'Software entity ID', required: true },
            { name: 'install_context', description: 'Where it will be installed (e.g. private_repo, production_server)', required: false },
        ],
    },
];
server.setRequestHandler(ListPromptsRequestSchema, async () => ({ prompts: PROMPTS }));
server.setRequestHandler(GetPromptRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    if (name === 'trust_decision') {
        const entity_id = args?.entity_id || '[entity_id]';
        const action = args?.action || '[action]';
        const value = args?.value_usd ? ` (value: $${args.value_usd})` : '';
        return {
            description: `Trust decision for ${entity_id}`,
            messages: [{
                    role: 'user',
                    content: {
                        type: 'text',
                        text: `I need to decide whether to allow entity "${entity_id}" to perform "${action}"${value}.\n\n` +
                            `Please:\n` +
                            `1. Call ep_trust_gate with entity_id="${entity_id}", action="${action}"${args?.value_usd ? `, value_usd=${args.value_usd}` : ''}\n` +
                            `2. If the gate passes, call ep_trust_profile to get the full profile\n` +
                            `3. Summarize: ALLOW, REVIEW, or DENY, with the key trust signals that drove the decision\n` +
                            `4. If DENY, explain what the entity would need to do to qualify`,
                    },
                }],
        };
    }
    if (name === 'receipt_quality_check') {
        const entity_id = args?.entity_id || '[entity_id]';
        const ref = args?.transaction_ref || '[transaction_ref]';
        return {
            description: `Receipt quality check for ${entity_id}`,
            messages: [{
                    role: 'user',
                    content: {
                        type: 'text',
                        text: `Before I submit a receipt for entity "${entity_id}" (ref: ${ref}), help me ensure it's accurate:\n\n` +
                            `1. Call ep_trust_profile to see their current trust state\n` +
                            `2. Ask me: What was the agent_behavior? (completed/retried_same/retried_different/abandoned/disputed)\n` +
                            `3. Ask me: What signal scores should I set? (delivery_accuracy, product_accuracy, price_integrity, return_processing — each 0-100)\n` +
                            `4. Warn me if any signals seem inconsistent with the agent_behavior\n` +
                            `5. Only submit with ep_submit_receipt when I confirm the data is accurate`,
                    },
                }],
        };
    }
    if (name === 'install_decision') {
        const entity_id = args?.entity_id || '[entity_id]';
        const ctx = args?.install_context || 'production';
        return {
            description: `Install decision for ${entity_id}`,
            messages: [{
                    role: 'user',
                    content: {
                        type: 'text',
                        text: `Should I install "${entity_id}" in my ${ctx} environment?\n\n` +
                            `Please:\n` +
                            `1. Call ep_install_preflight with entity_id="${entity_id}" (pre-action enforcement)\n` +
                            `2. Call ep_lineage to check for suspicious continuity gaps\n` +
                            `3. Call ep_trust_profile for full behavioral history\n` +
                            `4. Give me a clear INSTALL / REVIEW / DENY recommendation with reasons\n` +
                            `5. If REVIEW or DENY, list specific questions to investigate before proceeding`,
                    },
                }],
        };
    }
    throw new Error(`Unknown prompt: ${name}`);
});
// =============================================================================
// Start
// =============================================================================
const transport = new StdioServerTransport();
await server.connect(transport);
// Exported for integration tests only.
export { handleTool };
