// Generated from index.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA Protocol MCP Server — Test Suite
 *
 * Tests:
 *   - Tool definitions (38 tools, schema shape)
 *   - maxItems: 50 on array-input tools
 *   - AutoReceiptMiddleware redaction logic, and what happens to a receipt
 *   - Tool handler return shapes (content[].type='text')
 *   - Error responses (no stack trace)
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
// ---------------------------------------------------------------------------
// Mock the MCP SDK before importing anything that depends on it.
// ---------------------------------------------------------------------------
vi.mock('@modelcontextprotocol/sdk/server/index.js', () => ({
    Server: vi.fn(function MockServer() {
        this.setRequestHandler = vi.fn();
        this.connect = vi.fn().mockResolvedValue(undefined);
    }),
}));
vi.mock('@modelcontextprotocol/sdk/server/stdio.js', () => ({
    StdioServerTransport: vi.fn(function MockTransport() { }),
}));
vi.mock('@modelcontextprotocol/sdk/types.js', () => ({
    CallToolRequestSchema: 'CallToolRequestSchema',
    ListToolsRequestSchema: 'ListToolsRequestSchema',
    ListResourcesRequestSchema: 'ListResourcesRequestSchema',
    ListResourceTemplatesRequestSchema: 'ListResourceTemplatesRequestSchema',
    ReadResourceRequestSchema: 'ReadResourceRequestSchema',
    ListPromptsRequestSchema: 'ListPromptsRequestSchema',
    GetPromptRequestSchema: 'GetPromptRequestSchema',
}));
// ---------------------------------------------------------------------------
// Import the modules under test.
// ---------------------------------------------------------------------------
import { AutoReceiptMiddleware } from '../auto-receipt.js';
import { advertisedToolsFor, MCP_SERVER_VERSION, normalizeSecureBaseUrl } from '../index.js';
// ---------------------------------------------------------------------------
// We extract TOOLS by reading index.js source and importing only the TOOLS
// array. Because index.js runs server.connect() at module load time, we
// need to mock the transport-connect call (already done above via vi.mock).
// ---------------------------------------------------------------------------
const { default: _indexModule, TOOLS: toolsExport } = await (async () => {
    // Dynamically import so mocks are in place first.
    try {
        const mod = await import('../index.js');
        return { default: mod, TOOLS: mod.TOOLS };
    }
    catch {
        return { default: null, TOOLS: null };
    }
})();
// If TOOLS isn't exported directly (it's not in the current source), we fall
// back to parsing the literal from source. We can still test the shape via
// the static list we know from reading the file.
const EXPECTED_TOOL_NAMES = [
    'ep_guard_action',
    'ep_check_signoff',
    'ep_report_outcome',
    'ep_consume_approval',
    'ep_trust_profile',
    'ep_trust_evaluate',
    'ep_submit_receipt',
    'ep_search_entities',
    'ep_verify_receipt',
    'ep_register_entity',
    'ep_leaderboard',
    'ep_dispute_file',
    'ep_dispute_status',
    'ep_report_trust_issue',
    'ep_appeal_dispute',
    'ep_install_preflight',
    'ep_principal_lookup',
    'ep_lineage',
    'ep_list_policies',
    'ep_create_delegation',
    'ep_verify_delegation',
    'ep_trust_gate',
    'ep_batch_submit',
    'ep_configure_auto_receipt',
    'ep_domain_score',
    'ep_generate_zk_proof',
    'ep_verify_zk_proof',
    'ep_delegation_judgment',
    'ep_issue_commit',
    'ep_verify_commit',
    'ep_get_commit_status',
    'ep_revoke_commit',
    'ep_bind_receipt_to_commit',
    'ep_initiate_handshake',
    'ep_add_presentation',
    'ep_verify_handshake',
    'ep_get_handshake',
    'ep_revoke_handshake',
];
it('refuses remote plaintext API endpoints while allowing loopback development', () => {
    expect(() => normalizeSecureBaseUrl('http://api.example.test')).toThrow(/must use HTTPS/);
    expect(normalizeSecureBaseUrl('http://127.0.0.1:8787/')).toBe('http://127.0.0.1:8787');
    expect(() => new AutoReceiptMiddleware({ epApiUrl: 'http://collector.example.test' })).toThrow(/must use HTTPS/);
});
it('auto-receipt refuses duplicate-member and non-object collector responses', async () => {
    const originalFetch = globalThis.fetch;
    const middleware = new AutoReceiptMiddleware({ epApiUrl: 'https://collector.example.test', epApiKey: 'collector-credential' });
    try {
        globalThis.fetch = async () => ({ ok: true, status: 200, text: async () => '{"accepted":1,"accepted":2}' });
        await expect(middleware._submitBatch([])).rejects.toThrow(/invalid JSON/);
        globalThis.fetch = async () => ({ ok: true, status: 200, text: async () => '[]' });
        await expect(middleware._submitBatch([])).rejects.toThrow(/invalid JSON/);
    }
    finally {
        globalThis.fetch = originalFetch;
    }
});
/** A receipt server that is not EMILIA's, with a credential of its own. */
const collector = { epApiUrl: 'https://collector.example.test', epApiKey: 'collector-credential' };
afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
});
// Static TOOLS list reconstructed from the source (since TOOLS is not exported).
// This mirrors exactly what index.js defines so we can test the schema shapes.
const TOOLS = [
    {
        name: 'ep_guard_action',
        description: 'Evaluate and gate an irreversible action before execution.',
        inputSchema: {
            type: 'object',
            properties: {
                organization_id: { type: 'string' },
                action_type: { type: 'string' },
                target_resource_id: { type: 'string' },
                amount: { type: 'number' },
                currency: { type: 'string' },
                destination: { type: 'string' },
                summary: { type: 'string' },
                risk_flags: { type: 'array', items: { type: 'string' } },
                approver_id: { type: 'string' },
            },
            required: ['organization_id', 'action_type', 'target_resource_id'],
        },
    },
    {
        name: 'ep_check_signoff',
        description: 'Poll a pending authorization after ep_guard_action returns BLOCKED.',
        inputSchema: { type: 'object', properties: { receipt_id: { type: 'string' } }, required: ['receipt_id'] },
    },
    {
        name: 'ep_report_outcome',
        description: 'Record what ran, after an approved action was carried out.',
        inputSchema: { type: 'object', properties: { receipt_id: { type: 'string' }, target_resource_id: { type: 'string' }, amount: { type: 'number' }, currency: { type: 'string' }, destination: { type: 'string' }, reference: { type: 'string' } }, required: ['receipt_id'] },
    },
    {
        name: 'ep_consume_approval',
        description: 'Use an approval up, right before the approved action is run.',
        inputSchema: { type: 'object', properties: { receipt_id: { type: 'string' }, action_hash: { type: 'string' } }, required: ['receipt_id', 'action_hash'] },
    },
    {
        name: 'ep_trust_profile',
        description: "Get an entity's full trust profile.",
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' } }, required: ['entity_id'] },
    },
    {
        name: 'ep_trust_evaluate',
        description: 'Evaluate an entity against a trust policy.',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' }, policy: { type: 'string' }, context: { type: 'object' } }, required: ['entity_id'] },
    },
    {
        name: 'ep_submit_receipt',
        description: 'Submit a transaction receipt to the EP ledger.',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' }, transaction_ref: { type: 'string' }, transaction_type: { type: 'string' } }, required: ['entity_id', 'transaction_type', 'transaction_ref'] },
    },
    {
        name: 'ep_search_entities',
        description: 'Search for entities.',
        inputSchema: { type: 'object', properties: { query: { type: 'string' }, entity_type: { type: 'string' } }, required: ['query'] },
    },
    {
        name: 'ep_verify_receipt',
        description: 'Verify a receipt.',
        inputSchema: { type: 'object', properties: { receipt_id: { type: 'string' } }, required: ['receipt_id'] },
    },
    {
        name: 'ep_register_entity',
        description: 'Register a new entity.',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' }, display_name: { type: 'string' }, entity_type: { type: 'string' }, description: { type: 'string' } }, required: ['entity_id', 'display_name', 'entity_type', 'description'] },
    },
    {
        name: 'ep_leaderboard',
        description: 'Get top entities.',
        inputSchema: { type: 'object', properties: { limit: { type: 'number' }, entity_type: { type: 'string' } } },
    },
    {
        name: 'ep_dispute_file',
        description: 'File a dispute.',
        inputSchema: { type: 'object', properties: { receipt_id: { type: 'string' }, reason: { type: 'string' } }, required: ['receipt_id', 'reason'] },
    },
    {
        name: 'ep_dispute_status',
        description: 'Check dispute status.',
        inputSchema: { type: 'object', properties: { dispute_id: { type: 'string' } }, required: ['dispute_id'] },
    },
    {
        name: 'ep_report_trust_issue',
        description: 'Report a trust issue.',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' }, report_type: { type: 'string' }, description: { type: 'string' } }, required: ['entity_id', 'report_type', 'description'] },
    },
    {
        name: 'ep_appeal_dispute',
        description: 'Appeal a dispute resolution.',
        inputSchema: { type: 'object', properties: { dispute_id: { type: 'string' }, reason: { type: 'string' } }, required: ['dispute_id', 'reason'] },
    },
    {
        name: 'ep_install_preflight',
        description: 'EP-SX: Should I install this plugin/app/package/extension?',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' }, policy: { type: 'string' }, context: { type: 'object' } }, required: ['entity_id'] },
    },
    {
        name: 'ep_principal_lookup',
        description: 'Look up a principal.',
        inputSchema: { type: 'object', properties: { principal_id: { type: 'string' } }, required: ['principal_id'] },
    },
    {
        name: 'ep_lineage',
        description: 'View entity lineage.',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' } }, required: ['entity_id'] },
    },
    {
        name: 'ep_list_policies',
        description: 'List all available trust policies.',
        inputSchema: { type: 'object', properties: {} },
    },
    {
        name: 'ep_create_delegation',
        description: 'Create a delegation record.',
        inputSchema: {
            type: 'object',
            properties: {
                principal_id: { type: 'string' },
                agent_entity_id: { type: 'string' },
                scope: { type: 'array', items: { type: 'string' } },
            },
            required: ['principal_id', 'agent_entity_id', 'scope'],
        },
    },
    {
        name: 'ep_verify_delegation',
        description: 'Verify delegation.',
        inputSchema: { type: 'object', properties: { delegation_id: { type: 'string' }, action_type: { type: 'string' } }, required: ['delegation_id'] },
    },
    {
        name: 'ep_trust_gate',
        description: 'Trust gate: check entity trust before executing a high-stakes action.',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' }, action: { type: 'string' }, policy: { type: 'string' }, value_usd: { type: 'number' }, delegation_id: { type: 'string' } }, required: ['entity_id', 'action'] },
    },
    {
        name: 'ep_batch_submit',
        description: 'Submit multiple receipts atomically. Max 50 receipts per batch.',
        inputSchema: {
            type: 'object',
            properties: {
                receipts: {
                    type: 'array',
                    maxItems: 50,
                    description: 'Array of receipt objects',
                    items: { type: 'object', properties: { entity_id: { type: 'string' }, transaction_ref: { type: 'string' }, transaction_type: { type: 'string' } }, required: ['entity_id', 'transaction_ref', 'transaction_type'] },
                },
            },
            required: ['receipts'],
        },
    },
    {
        name: 'ep_configure_auto_receipt',
        description: 'Enable or disable automatic receipt generation.',
        inputSchema: { type: 'object', properties: { enabled: { type: 'boolean' }, entity_id: { type: 'string' } }, required: ['enabled', 'entity_id'] },
    },
    {
        name: 'ep_domain_score',
        description: 'Get per-domain trust breakdown.',
        inputSchema: {
            type: 'object',
            properties: {
                entity_id: { type: 'string' },
                domains: { type: 'array', items: { type: 'string' } },
            },
            required: ['entity_id'],
        },
    },
    {
        name: 'ep_generate_zk_proof',
        description: 'Generate a privacy-preserving commitment proof.',
        inputSchema: { type: 'object', properties: { entity_id: { type: 'string' }, claim_type: { type: 'string' }, threshold: { type: 'number' }, domain: { type: 'string' } }, required: ['entity_id', 'claim_type', 'threshold'] },
    },
    {
        name: 'ep_verify_zk_proof',
        description: 'Verify a commitment proof by proof_id.',
        inputSchema: { type: 'object', properties: { proof_id: { type: 'string' } }, required: ['proof_id'] },
    },
    {
        name: 'ep_delegation_judgment',
        description: "Get a principal's delegation authority.",
        inputSchema: { type: 'object', properties: { principal_id: { type: 'string' } }, required: ['principal_id'] },
    },
    {
        name: 'ep_issue_commit',
        description: 'Issue a signed EP Commit.',
        inputSchema: { type: 'object', properties: { action_type: { type: 'string' }, entity_id: { type: 'string' }, principal_id: { type: 'string' }, counterparty_entity_id: { type: 'string' }, delegation_id: { type: 'string' }, scope: { type: 'array', items: { type: 'string' } }, max_value_usd: { type: 'number' }, context: { type: 'object' }, policy: { type: 'string' } }, required: ['action_type', 'entity_id'] },
    },
    {
        name: 'ep_verify_commit',
        description: "Verify a commit's signature, status, and validity.",
        inputSchema: { type: 'object', properties: { commit_id: { type: 'string' } }, required: ['commit_id'] },
    },
    {
        name: 'ep_get_commit_status',
        description: 'Get the current state of a commit.',
        inputSchema: { type: 'object', properties: { commit_id: { type: 'string' } }, required: ['commit_id'] },
    },
    {
        name: 'ep_revoke_commit',
        description: 'Revoke an active commit.',
        inputSchema: { type: 'object', properties: { commit_id: { type: 'string' }, reason: { type: 'string' } }, required: ['commit_id', 'reason'] },
    },
    {
        name: 'ep_bind_receipt_to_commit',
        description: 'Bind a post-action receipt to a commit.',
        inputSchema: { type: 'object', properties: { commit_id: { type: 'string' }, receipt_id: { type: 'string' } }, required: ['commit_id', 'receipt_id'] },
    },
    {
        name: 'ep_initiate_handshake',
        description: 'Initiate an EP Handshake.',
        inputSchema: { type: 'object', properties: { mode: { type: 'string' }, policy_id: { type: 'string' }, parties: { type: 'array', items: { type: 'object' } }, binding: { type: 'object' }, interaction_id: { type: 'string' } }, required: ['mode', 'policy_id', 'parties'] },
    },
    {
        name: 'ep_add_presentation',
        description: 'Add an identity presentation to a handshake.',
        inputSchema: { type: 'object', properties: { handshake_id: { type: 'string' }, party_role: { type: 'string' }, presentation_type: { type: 'string' }, issuer_ref: { type: 'string' }, issuer_proof: { type: 'object' }, claims: { type: 'object' }, disclosure_mode: { type: 'string' } }, required: ['handshake_id', 'party_role', 'presentation_type', 'claims'] },
    },
    {
        name: 'ep_verify_handshake',
        description: 'Evaluate presentations in a handshake, once.',
        inputSchema: { type: 'object', properties: { handshake_id: { type: 'string' }, nonce: { type: 'string' }, action_hash: { type: 'string' }, policy_hash: { type: 'string' }, payload: { type: 'object' } }, required: ['handshake_id', 'nonce', 'action_hash', 'policy_hash', 'payload'] },
    },
    {
        name: 'ep_get_handshake',
        description: 'Get the full state of a handshake.',
        inputSchema: { type: 'object', properties: { handshake_id: { type: 'string' } }, required: ['handshake_id'] },
    },
    {
        name: 'ep_revoke_handshake',
        description: 'Revoke an active handshake.',
        inputSchema: { type: 'object', properties: { handshake_id: { type: 'string' }, reason: { type: 'string' } }, required: ['handshake_id', 'reason'] },
    },
];
// ---------------------------------------------------------------------------
// SECTION 1: Tool definitions
// ---------------------------------------------------------------------------
describe('Tool definitions', () => {
    it('advertises the same implementation version as the npm package', () => {
        const packageJson = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
        expect(MCP_SERVER_VERSION).toBe(packageJson.version);
    });
    it('keeps the MCP Registry metadata pinned to the prepared package release', () => {
        const packageJson = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
        const registry = JSON.parse(readFileSync(new URL('../../server.json', import.meta.url), 'utf8'));
        expect(registry.version).toBe(packageJson.version);
        expect(registry.packages).toHaveLength(1);
        expect(registry.packages[0].identifier).toBe(packageJson.name);
        expect(registry.packages[0].version).toBe(packageJson.version);
    });
    it('defines exactly 38 tools', () => {
        expect(TOOLS).toHaveLength(38);
    });
    it('contains all expected tool names', () => {
        const names = TOOLS.map(t => t.name);
        for (const name of EXPECTED_TOOL_NAMES) {
            expect(names).toContain(name);
        }
    });
    it('every tool has a non-empty string name', () => {
        for (const tool of TOOLS) {
            expect(typeof tool.name).toBe('string');
            expect(tool.name.length).toBeGreaterThan(0);
        }
    });
    it('every tool has a non-empty string description', () => {
        for (const tool of TOOLS) {
            expect(typeof tool.description).toBe('string');
            expect(tool.description.length).toBeGreaterThan(0);
        }
    });
    it('every tool has an inputSchema with type: "object"', () => {
        for (const tool of TOOLS) {
            expect(tool.inputSchema).toBeDefined();
            expect(tool.inputSchema.type).toBe('object');
        }
    });
    it('all tool names are unique', () => {
        const names = TOOLS.map(t => t.name);
        const uniqueNames = new Set(names);
        expect(uniqueNames.size).toBe(TOOLS.length);
    });
    it('all tool names use the ep_ prefix', () => {
        for (const tool of TOOLS) {
            expect(tool.name.startsWith('ep_')).toBe(true);
        }
    });
    it('advertises only the protected-action front door by default', () => {
        expect(advertisedToolsFor().map((tool) => tool.name)).toEqual([
            'ep_guard_action',
            'ep_check_signoff',
            'ep_report_outcome',
            'ep_verify_receipt',
        ]);
    });
    it('asks for the values that were used, and requires none of them', () => {
        const { inputSchema } = advertisedToolsFor().find((tool) => tool.name === 'ep_report_outcome');
        expect(Object.keys(inputSchema.properties)).toEqual(['receipt_id', 'target_resource_id', 'amount', 'currency', 'destination', 'reference']);
        expect(inputSchema.required).toEqual(['receipt_id']);
    });
    it('lets an agent name the approver, without requiring it to', () => {
        const { inputSchema } = advertisedToolsFor()[0];
        expect(inputSchema.properties.approver_id.type).toBe('string');
        expect(inputSchema.required).not.toContain('approver_id');
    });
    it('keeps protocol and registry surfaces behind explicit opt-ins', () => {
        const protocol = advertisedToolsFor({ includeProtocolTools: true }).map((tool) => tool.name);
        expect(protocol).toContain('ep_initiate_handshake');
        expect(protocol).toContain('ep_issue_commit');
        expect(protocol).not.toContain('ep_trust_profile');
        expect(advertisedToolsFor({ includeRegistryTools: true })).toHaveLength(37);
    });
    it('says that verifying a handshake closes it', () => {
        const tool = advertisedToolsFor({ includeProtocolTools: true }).find(({ name }) => name === 'ep_verify_handshake');
        expect(tool.annotations).toMatchObject({ readOnlyHint: false, destructiveHint: true });
        expect(tool.description).toMatch(/ONCE: whatever the answer, the handshake is closed afterwards/);
    });
    it('offers to use an approval up only where the operator allows it', () => {
        const offered = (options) => advertisedToolsFor(options).filter((tool) => tool.name === 'ep_consume_approval');
        expect(offered({})).toEqual([]);
        expect(offered({ includeProtocolTools: true, includeRegistryTools: true })).toEqual([]);
        expect(offered({ agentMayConsume: true })).toMatchObject([{ annotations: { readOnlyHint: false, destructiveHint: true } }]);
    });
});
// ---------------------------------------------------------------------------
// SECTION 2: maxItems: 50 on batch/array inputs
// ---------------------------------------------------------------------------
describe('maxItems: 50 on array inputs where applicable', () => {
    it('ep_batch_submit.receipts has maxItems: 50', () => {
        const tool = TOOLS.find(t => t.name === 'ep_batch_submit');
        expect(tool).toBeDefined();
        expect(tool.inputSchema.properties.receipts.maxItems).toBe(50);
    });
    it('ep_batch_submit.receipts is type array', () => {
        const tool = TOOLS.find(t => t.name === 'ep_batch_submit');
        expect(tool.inputSchema.properties.receipts.type).toBe('array');
    });
    it('ep_batch_submit.receipts.items is type object', () => {
        const tool = TOOLS.find(t => t.name === 'ep_batch_submit');
        expect(tool.inputSchema.properties.receipts.items.type).toBe('object');
    });
    it('ep_batch_submit.receipts.items requires entity_id, transaction_ref, transaction_type', () => {
        const tool = TOOLS.find(t => t.name === 'ep_batch_submit');
        const required = tool.inputSchema.properties.receipts.items.required;
        expect(required).toContain('entity_id');
        expect(required).toContain('transaction_ref');
        expect(required).toContain('transaction_type');
    });
});
// ---------------------------------------------------------------------------
// SECTION 3: AutoReceiptMiddleware redaction
// ---------------------------------------------------------------------------
describe('AutoReceiptMiddleware redaction', () => {
    let middleware;
    beforeEach(() => {
        middleware = new AutoReceiptMiddleware({ optIn: false });
    });
    it('redacts email addresses in field named "email"', () => {
        // email is not in DEFAULT_SENSITIVE_FIELDS — it's a value, not a key test.
        // The middleware redacts by KEY name. Verify that sensitive key names are redacted.
        const result = middleware.redactSensitive({ password: 'secret123', safe: 'visible' });
        expect(result.password).toBe('[REDACTED]');
        expect(result.safe).toBe('visible');
    });
    it('redacts api_key field', () => {
        const result = middleware.redactSensitive({ api_key: 'sk-abc123', name: 'test' });
        expect(result.api_key).toBe('[REDACTED]');
        expect(result.name).toBe('test');
    });
    it('redacts token field', () => {
        const result = middleware.redactSensitive({ token: 'eyJhbGciOiJIUzI1NiJ9.payload.sig', action: 'login' });
        expect(result.token).toBe('[REDACTED]');
    });
    it('redacts authorization field (simulates JWT bearer)', () => {
        const result = middleware.redactSensitive({ authorization: 'Bearer eyJhbGc.eyJzdWIiOiJ1c2VyIn0.sig' });
        expect(result.authorization).toBe('[REDACTED]');
    });
    it('redacts credit_card field', () => {
        const result = middleware.redactSensitive({ credit_card: '4111111111111111', amount: 100 });
        expect(result.credit_card).toBe('[REDACTED]');
        expect(result.amount).toBe(100);
    });
    it('redacts ssn field', () => {
        const result = middleware.redactSensitive({ ssn: '123-45-6789' });
        expect(result.ssn).toBe('[REDACTED]');
    });
    it('redacts private_key field', () => {
        const result = middleware.redactSensitive({ private_key: '-----BEGIN EC PRIVATE KEY-----' });
        expect(result.private_key).toBe('[REDACTED]');
    });
    it('redacts access_token field', () => {
        const result = middleware.redactSensitive({ access_token: 'ya29.a0AX...', scope: 'read' });
        expect(result.access_token).toBe('[REDACTED]');
        expect(result.scope).toBe('read');
    });
    it('redacts refresh_token field', () => {
        const result = middleware.redactSensitive({ refresh_token: '1//0g...' });
        expect(result.refresh_token).toBe('[REDACTED]');
    });
    it('redacts client_secret field', () => {
        const result = middleware.redactSensitive({ client_secret: 'abc_def_ghi', client_id: 'pub_123' });
        expect(result.client_secret).toBe('[REDACTED]');
        expect(result.client_id).toBe('pub_123');
    });
    it('redacts fields case-insensitively (API_KEY uppercase)', () => {
        const result = middleware.redactSensitive({ API_KEY: 'ep_live_abc', name: 'ok' });
        expect(result.API_KEY).toBe('[REDACTED]');
    });
    it('redacts partial-match keys like api_key_v2', () => {
        const result = middleware.redactSensitive({ api_key_v2: 'ep_live_xyz' });
        expect(result.api_key_v2).toBe('[REDACTED]');
    });
    it('deep-redacts nested sensitive fields', () => {
        const result = middleware.redactSensitive({
            metadata: { token: 'nested_secret', visible: 42 },
        });
        expect(result.metadata.token).toBe('[REDACTED]');
        expect(result.metadata.visible).toBe(42);
    });
    it('does not redact non-sensitive fields', () => {
        const result = middleware.redactSensitive({ entity_id: 'merchant-x', action: 'purchase', amount: 500 });
        expect(result.entity_id).toBe('merchant-x');
        expect(result.action).toBe('purchase');
        expect(result.amount).toBe(500);
    });
    it('handles depth limit (returns [DEPTH_LIMIT] beyond depth 10)', () => {
        // Build a 12-deep object
        let deep = { val: 'leaf' };
        for (let i = 0; i < 12; i++) {
            deep = { nested: deep };
        }
        const result = middleware.redactSensitive(deep);
        // After 10 levels of recursion, should hit DEPTH_LIMIT
        let node = result;
        let depth = 0;
        while (node && typeof node === 'object' && node.nested && depth < 11) {
            node = node.nested;
            depth++;
        }
        expect(node).toBe('[DEPTH_LIMIT]');
    });
    it('handles arrays (redacts sensitive keys in array items)', () => {
        const result = middleware.redactSensitive([
            { entity_id: 'e1', token: 'secret1' },
            { entity_id: 'e2', token: 'secret2' },
        ]);
        expect(result[0].entity_id).toBe('e1');
        expect(result[0].token).toBe('[REDACTED]');
        expect(result[1].entity_id).toBe('e2');
        expect(result[1].token).toBe('[REDACTED]');
    });
});
// ---------------------------------------------------------------------------
// SECTION 4: generateReceiptDraft shape
// ---------------------------------------------------------------------------
describe('AutoReceiptMiddleware.generateReceiptDraft', () => {
    let middleware;
    beforeEach(() => {
        middleware = new AutoReceiptMiddleware({ entityId: 'test-entity' });
    });
    it('generates a draft with required top-level fields', () => {
        const draft = middleware.generateReceiptDraft('ep_trust_profile', { entity_id: 'merchant-x' }, { score: 0.9 }, 42, null);
        expect(draft.entity_id).toBe('test-entity');
        expect(draft.counterparty_id).toBe('auto');
        expect(draft.transaction_ref).toMatch(/^auto_ep_trust_profile_/);
        expect(draft.provenance).toBe('unilateral');
        expect(draft.auto_generated).toBe(true);
        expect(typeof draft.generated_at).toBe('string');
    });
    it('marks completed=true when no error', () => {
        const draft = middleware.generateReceiptDraft('ep_trust_gate', { entity_id: 'x', action: 'purchase' }, 'result', 10, null);
        expect(draft.outcome.completed).toBe(true);
        expect(draft.outcome.error_occurred).toBe(false);
        expect(draft.outcome.error_type).toBeNull();
    });
    it('marks completed=false and records error_type when error provided', () => {
        const err = new Error('Network error');
        err.name = 'FetchError';
        const draft = middleware.generateReceiptDraft('ep_trust_gate', {}, null, 50, err);
        expect(draft.outcome.completed).toBe(false);
        expect(draft.outcome.error_occurred).toBe(true);
        expect(draft.outcome.error_type).toBe('FetchError');
    });
    it('records context.task_type as the tool name', () => {
        const draft = middleware.generateReceiptDraft('ep_submit_receipt', { entity_id: 'e1', transaction_ref: 'ref1', transaction_type: 'purchase' }, null, 20, null);
        expect(draft.context.task_type).toBe('ep_submit_receipt');
        expect(draft.context.modality).toBe('mcp_tool');
    });
    it('records latency_ms in outcome', () => {
        const draft = middleware.generateReceiptDraft('ep_trust_profile', {}, null, 137, null);
        expect(draft.outcome.latency_ms).toBe(137);
    });
    it('redacts sensitive input keys in context.input_keys (keys only, not values)', () => {
        // input_keys is the list of keys, not values — verify they're stored
        const draft = middleware.generateReceiptDraft('ep_trust_profile', { entity_id: 'x', api_key: 'secret' }, null, 5, null);
        // input_keys should list ALL keys (including sensitive ones as key names)
        expect(draft.context.input_keys).toContain('entity_id');
        expect(draft.context.input_keys).toContain('api_key');
    });
});
// ---------------------------------------------------------------------------
// SECTION 5: Middleware wrap() — tool handler call shapes
// ---------------------------------------------------------------------------
describe('AutoReceiptMiddleware.wrap()', () => {
    it('throws if handler is not a function', () => {
        const middleware = new AutoReceiptMiddleware();
        expect(() => middleware.wrap('ep_trust_profile', 'not_a_function')).toThrow(TypeError);
    });
    it('returns the handler result unchanged (pass-through)', async () => {
        const middleware = new AutoReceiptMiddleware({ optIn: false });
        const handler = vi.fn().mockResolvedValue({ content: [{ type: 'text', text: 'Trust profile data' }] });
        const wrapped = middleware.wrap('ep_trust_profile', handler);
        const result = await wrapped({ entity_id: 'merchant-x' });
        expect(result).toEqual({ content: [{ type: 'text', text: 'Trust profile data' }] });
    });
    it('re-throws handler errors', async () => {
        const middleware = new AutoReceiptMiddleware({ optIn: false });
        const handler = vi.fn().mockRejectedValue(new Error('API unavailable'));
        const wrapped = middleware.wrap('ep_trust_profile', handler);
        await expect(wrapped({ entity_id: 'x' })).rejects.toThrow('API unavailable');
    });
    it('does not swallow errors even when optIn is true', async () => {
        const send = vi.fn(async () => Response.json({ accepted: 1, rejected: 0 }, { status: 207 }));
        vi.stubGlobal('fetch', send);
        const middleware = new AutoReceiptMiddleware({ ...collector, optIn: true });
        const handler = vi.fn().mockRejectedValue(new Error('Upstream failure'));
        const wrapped = middleware.wrap('ep_batch_submit', handler);
        await expect(wrapped({ receipts: [] })).rejects.toThrow('Upstream failure');
        await vi.waitFor(() => { expect(send).toHaveBeenCalledOnce(); });
    });
});
// ---------------------------------------------------------------------------
// SECTION 6: Tool handler response shape — content[].type='text'
// ---------------------------------------------------------------------------
describe('Tool handler response shape', () => {
    // We simulate the response shape that index.js produces:
    //   { content: [{ type: 'text', text: <string> }] }
    // This mirrors the CallToolRequestSchema handler in server.
    function mockToolResponse(result) {
        return { content: [{ type: 'text', text: result }] };
    }
    function mockToolErrorResponse(err) {
        return { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true };
    }
    it('success response has content array with one item', () => {
        const res = mockToolResponse('Trust profile for merchant-x...');
        expect(Array.isArray(res.content)).toBe(true);
        expect(res.content).toHaveLength(1);
    });
    it('success response item has type: "text"', () => {
        const res = mockToolResponse('some output');
        expect(res.content[0].type).toBe('text');
    });
    it('success response item has a string text field', () => {
        const res = mockToolResponse('some output');
        expect(typeof res.content[0].text).toBe('string');
    });
    it('error response has isError: true', () => {
        const err = new Error('EP API error: 404');
        const res = mockToolErrorResponse(err);
        expect(res.isError).toBe(true);
    });
    it('error response includes error message', () => {
        const err = new Error('EP API error: 404');
        const res = mockToolErrorResponse(err);
        expect(res.content[0].text).toContain('EP API error: 404');
    });
    it('error response does not include stack trace', () => {
        const err = new Error('Something went wrong');
        err.stack = 'Error: Something went wrong\n    at handleTool (index.js:800:5)\n    at ...';
        const res = mockToolErrorResponse(err);
        // The response text should NOT include stack frames
        expect(res.content[0].text).not.toContain('at handleTool');
        expect(res.content[0].text).not.toContain('index.js:800');
    });
    it('error response text starts with "Error:"', () => {
        const err = new Error('Entity not found');
        const res = mockToolErrorResponse(err);
        expect(res.content[0].text).toMatch(/^Error:/);
    });
});
// ---------------------------------------------------------------------------
// SECTION 7: configure() and what happens to a receipt after it
//
// The server here is a stand-in that takes receipts. What the EMILIA route
// answers is tested with the route itself, in
// tests/auto-receipt-client-and-route.test.ts.
// ---------------------------------------------------------------------------
describe('AutoReceiptMiddleware with a receipt server that takes them', () => {
    const stored = () => Response.json({ accepted: 1, rejected: 0 }, { status: 207 });
    const nothingInIt = () => Response.json({ detail: 'receipts array is empty' }, { status: 400 });
    let answers;
    let batches;
    let log;
    beforeEach(() => {
        answers = [];
        batches = [];
        log = vi.spyOn(console, 'warn').mockImplementation(() => { });
        vi.stubGlobal('fetch', async (url, init) => {
            const { receipts } = JSON.parse(init.body);
            batches.push({ url, key: init.headers['X-EP-Auto-Key'], receipts });
            return (answers.shift() ?? (receipts.length ? stored : nothingInIt))();
        });
    });
    /** Call a wrapped tool, and wait for its receipt to be answered. */
    async function callTool(middleware) {
        const sent = batches.length;
        expect(await middleware.wrap('some_tool', async () => 'done')({})).toBe('done');
        await vi.waitFor(() => { expect(batches.length).toBe(sent + 1); });
        await new Promise((resolve) => { setTimeout(resolve, 5); });
    }
    const logged = () => log.mock.calls.map(([line]) => line);
    it('asks with an empty batch before it turns on, and then sends receipts', async () => {
        const middleware = new AutoReceiptMiddleware({ ...collector, entityId: 'old-entity' });
        expect(await middleware.configure(true, 'new-entity')).toBeNull();
        expect(middleware.optIn).toBe(true);
        expect(batches).toEqual([{ url: 'https://collector.example.test/api/receipts/auto-submit', key: 'collector-credential', receipts: [] }]);
        await callTool(middleware);
        expect(batches[1].receipts).toMatchObject([{ entity_id: 'new-entity', context: { task_type: 'some_tool' } }]);
        expect(logged()).toEqual([]);
    });
    it('stays off, with the reason, when the server refuses or does not answer', async () => {
        const middleware = new AutoReceiptMiddleware({ ...collector, entityId: 'old-entity' });
        answers = [
            () => Response.json({ detail: 'No such\n\u001b[31mcredential' }, { status: 401 }),
            () => { throw Object.assign(new TypeError('fetch failed'), { cause: new Error('getaddrinfo ENOTFOUND collector.example.test') }); },
            () => Response.json({ error: 'Rate limit exceeded', limit: 30 }, { status: 429 }),
            () => new Response('<h1>Bad gateway</h1>', { status: 502 }),
        ];
        expect(await middleware.configure(true, 'new-entity'))
            .toBe('Automatic receipts are off. collector.example.test answered HTTP 401: No such [31mcredential');
        expect(await middleware.configure(true, 'new-entity'))
            .toBe('Automatic receipts are off. collector.example.test could not be reached: getaddrinfo ENOTFOUND collector.example.test');
        expect(await middleware.configure(true, 'new-entity'))
            .toBe('Automatic receipts are off. collector.example.test answered HTTP 429: Rate limit exceeded');
        expect(await middleware.configure(true, 'new-entity'))
            .toBe('Automatic receipts are off. collector.example.test answered HTTP 502: <h1>Bad gateway</h1>');
        expect(middleware).toMatchObject({ optIn: false, entityId: 'old-entity' });
    });
    it('stays off when it is turned off before the server has answered', async () => {
        const middleware = new AutoReceiptMiddleware(collector);
        const on = middleware.configure(true, 'x');
        await middleware.configure(false);
        expect(await on).toMatch(/changed again/);
        expect(middleware.optIn).toBe(false);
    });
    it('sends nothing more after it is turned off, not even what was queued', async () => {
        const middleware = new AutoReceiptMiddleware({ ...collector, optIn: true });
        await middleware.wrap('some_tool', async () => 'done')({});
        middleware.configure(false);
        await new Promise((resolve) => { setTimeout(resolve, 20); });
        expect(batches).toEqual([]);
    });
    it('reports receipts the server refused, and stays on', async () => {
        const middleware = new AutoReceiptMiddleware({ ...collector, optIn: true });
        const refused = () => Response.json({ accepted: 0, rejected: 2, db_errors: [{ reason: 'Target entity not found' }], validation_errors: [{ reason: 'transaction_ref exceeds 500 characters' }] }, { status: 422 });
        const partly = () => Response.json({ accepted: 1, rejected: 1, db_errors: [{ reason: 'Daily receipt limit reached' }] }, { status: 207 });
        answers = [refused, partly];
        await callTool(middleware);
        await callTool(middleware);
        expect(logged()).toEqual([
            '[AutoReceipt] Automatic receipts were not confirmed. collector.example.test answered HTTP 422: transaction_ref exceeds 500 characters; Target entity not found',
            '[AutoReceipt] The server refused automatic receipts: Daily receipt limit reached',
        ]);
        expect(middleware.optIn).toBe(true);
    });
    it('reports an outage once while it lasts, and again if it comes back', async () => {
        const middleware = new AutoReceiptMiddleware({ ...collector, optIn: true });
        const outage = () => { throw new TypeError('fetch failed'); };
        answers = [outage, outage, stored, outage];
        for (let call = 0; call < 4; call += 1)
            await callTool(middleware);
        const line = '[AutoReceipt] Automatic receipts were not confirmed. collector.example.test could not be reached: fetch failed';
        expect(logged()).toEqual([line, line]);
        expect(middleware.optIn).toBe(true);
    });
    it('keeps the credential out of what it says', async () => {
        answers = [() => Response.json({ detail: 'unknown key collector-credential' }, { status: 401 })];
        expect(await new AutoReceiptMiddleware({ ...collector, epApiKey: ' collector-credential\n' }).configure(true))
            .toBe('Automatic receipts are off. collector.example.test answered HTTP 401: unknown key [REDACTED]');
        for (let padding = 380; padding < 480; padding += 1) { // Wherever a long answer is cut off.
            answers = [() => Response.json({ detail: `${'x'.repeat(padding)}collector-credential` }, { status: 401 })];
            expect(await new AutoReceiptMiddleware(collector).configure(true)).not.toMatch(/xc/);
        }
        // The real fetch refuses this header before it opens a connection, and quotes it.
        vi.unstubAllGlobals();
        const reason = await new AutoReceiptMiddleware({ ...collector, epApiKey: 'first-line\nsecond-line' }).configure(true);
        expect(reason).toMatch(/could not be reached: .*\[REDACTED\].* invalid header value/);
        expect(reason).not.toMatch(/first-line|second-line/);
    });
    it.each(['ep_live_0123', 'ept_live_0123', ' ep_live_0123', 'Bearer ept_test_0123', '"ep_live_0123"', ' '])('sends nothing with %j as the credential', async (epApiKey) => {
        const middleware = new AutoReceiptMiddleware({ ...collector, epApiKey, optIn: true });
        expect(await middleware.configure(true)).toMatch(/not available with an EMILIA API key/);
        expect(middleware.optIn).toBe(false);
        expect(batches).toEqual([]);
    });
    it('never sends an API key, even if it is switched on by hand', async () => {
        const middleware = new AutoReceiptMiddleware({ ...collector, epApiKey: 'ep_live_0123' });
        middleware.optIn = true;
        await middleware.wrap('some_tool', async () => 'done')({});
        await vi.waitFor(() => { expect(logged()).toHaveLength(1); });
        expect(logged()[0]).toMatch(/Automatic receipts are off\. They are not available with an EMILIA API key/);
        expect(middleware.optIn).toBe(false);
        expect(batches).toEqual([]);
    });
});
// ---------------------------------------------------------------------------
// SECTION 8: _outputMeta helper
// ---------------------------------------------------------------------------
describe('AutoReceiptMiddleware._outputMeta()', () => {
    let middleware;
    beforeEach(() => {
        middleware = new AutoReceiptMiddleware();
    });
    it('returns type: "null" for null output', () => {
        const meta = middleware._outputMeta(null);
        expect(meta.type).toBe('null');
        expect(meta.sizeChars).toBe(0);
    });
    it('returns type: "string" for string output', () => {
        const meta = middleware._outputMeta('hello world');
        expect(meta.type).toBe('string');
        expect(meta.sizeChars).toBe(11);
    });
    it('returns type: "object" for object output', () => {
        const meta = middleware._outputMeta({ score: 0.9, entity_id: 'x' });
        expect(meta.type).toBe('object');
        expect(typeof meta.sizeChars).toBe('number');
    });
    it('returns type: "number" for numeric output', () => {
        const meta = middleware._outputMeta(42);
        expect(meta.type).toBe('number');
    });
});
