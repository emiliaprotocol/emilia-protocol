// Generated from default-host.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA Protocol MCP Server — default settings
 *
 * With no URL configured, tool calls and automatic receipts have to reach the
 * host that serves the API. Both refuse redirects, and a lost automatic receipt
 * is silent, so a default that redirects would go unnoticed.
 */
import { describe, it, expect, vi, beforeAll, beforeEach, afterAll } from 'vitest';
import { startProductionHosts } from '../../tests/helpers/production-hosts.mjs';
const { handlers } = vi.hoisted(() => ({ handlers: new Map() }));
vi.mock('@modelcontextprotocol/sdk/server/index.js', () => ({
    Server: vi.fn(function MockServer() {
        this.setRequestHandler = (schema, handler) => handlers.set(schema, handler);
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
let hosts;
beforeAll(async () => {
    hosts = await startProductionHosts({ policies: [] });
    vi.stubGlobal('fetch', hosts.fetch);
    vi.stubEnv('EP_BASE_URL', undefined);
    vi.stubEnv('EP_AUTO_RECEIPT_URL', undefined);
    vi.stubEnv('EP_AUTO_RECEIPT_KEY', undefined);
    vi.stubEnv('EP_API_KEY', 'ep_test_key');
    vi.stubEnv('EP_AUTO_RECEIPT_OPT_IN', 'true');
});
beforeEach(() => { hosts.received.length = 0; });
afterAll(async () => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    await hosts.close();
});
const requests = () => hosts.received.map(({ method, path }) => `${method} ${path}`);
describe('default settings', () => {
    it('delivers a tool call and its automatic receipt', async () => {
        await import('../index.js');
        const callTool = handlers.get('CallToolRequestSchema');
        const result = await callTool({ params: { name: 'ep_list_policies', arguments: {} } });
        expect(result.isError, result.content[0].text).toBeUndefined();
        await vi.waitFor(() => {
            expect(requests()).toEqual(['GET /api/policies', 'POST /api/receipts/auto-submit']);
        });
        const [receipt] = JSON.parse(hosts.received[1].body).receipts;
        expect(receipt.context.task_type).toBe('ep_list_policies');
    });
    it('delivers receipts from AutoReceiptMiddleware used on its own', async () => {
        const { AutoReceiptMiddleware } = await import('../auto-receipt.js');
        const middleware = new AutoReceiptMiddleware({ epApiKey: 'ep_test_key', optIn: true });
        await middleware.wrap('some_tool', async () => 'done')({});
        await vi.waitFor(() => { expect(requests()).toEqual(['POST /api/receipts/auto-submit']); });
    });
});
