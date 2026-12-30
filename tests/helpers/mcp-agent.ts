// SPDX-License-Identifier: Apache-2.0
/**
 * An agent on the MCP server, for tests of what the agent is told. The bundle runs as it
 * ships, over the MCP protocol. Between it and the service is a line that a test can cut.
 */
import http from 'node:http';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { TestContext } from 'vitest';

type Answer = { status: number; body: any };

/** An agent. `use` returns the text that a tool answers. */
export async function startAgent({ onTestFinished }: TestContext, env: Record<string, string>) {
  const client = new Client({ name: 'test-agent', version: '1' });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: ['mcp-server/bundle.js'], cwd: path.resolve(import.meta.dirname, '../..'), stderr: 'ignore',
    env: { PATH: process.env.PATH!, ...env },
  }));
  onTestFinished(() => client.close());
  return {
    tools: async () => (await client.listTools()).tools.map(({ name }) => name),
    use: async (name: string, input: Record<string, unknown>) => ((await client.callTool({ name, arguments: input })) as any).content[0].text as string,
  };
}

/**
 * Passes requests on. Cut "before" the service gets them, or "after", so that only the
 * answer is lost. `change` can put another answer in the place of the real one.
 */
export async function startLine({ onTestFinished }: TestContext, target: string) {
  const line = {
    cut: null as 'before' | 'after' | null,
    change: (_url: string, answer: Answer): Answer => answer,
    url: '',
  };
  const server = http.createServer(async (request, response) => {
    let body = '';
    for await (const chunk of request.setEncoding('utf8')) body += chunk;
    if (line.cut === 'before') return void request.socket.destroy();
    const { authorization } = request.headers;
    const real = await fetch(target + request.url, {
      method: request.method, body: body || undefined,
      headers: { 'content-type': 'application/json', ...(authorization ? { authorization } : {}) },
    });
    const answer = line.change(request.url!, { status: real.status, body: await real.json() });
    if (line.cut === 'after') return void request.socket.destroy();
    response.writeHead(answer.status, { 'content-type': 'application/json' }).end(JSON.stringify(answer.body));
  });
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  onTestFinished(() => { server.close(); server.closeAllConnections(); });
  line.url = `http://127.0.0.1:${(server.address() as any).port}`;
  return line;
}
