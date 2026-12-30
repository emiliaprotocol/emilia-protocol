// SPDX-License-Identifier: Apache-2.0
//
// The bare domain answers every request with a 308 to www. Plain curl then
// prints "Redirecting..." and many clients drop the API key when they follow
// it, so whatever tells a caller where to send API requests must name www.
// Identifiers such as https://emiliaprotocol.ai/errors/... are names, not
// addresses. They keep the bare domain, and this test does not look at them.

import { globSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import YAML from 'yaml';

const ROOT = resolve(import.meta.dirname, '..');
const API_HOST = 'www.emiliaprotocol.ai';

const HOST = String.raw`https?://((?:[\w-]+\.)*emiliaprotocol\.(?:ai|com))`;
const ADDRESSES = [
  // A full API address.
  new RegExp(String.raw`${HOST}/api\b`, 'g'),
  // A base URL setting: EP_BASE, EP_BASE_URL, baseUrl, endpoint.
  new RegExp(String.raw`\b(?:EP_BASE|(?:EP_)?BASE_URL|base_url|baseUrl|endpoint)\b[^\n]{0,60}?${HOST}`, 'g'),
];

const read = (file: string) => readFileSync(resolve(ROOT, file), 'utf8');

/** Addresses in `text` that send an API caller to any host other than www. */
function wrongApiHosts(text: string): string[] {
  const plain = text.replace(/<\/?span[^>]*>/g, '');
  return ADDRESSES.flatMap((pattern) => [...plain.matchAll(pattern)])
    .filter(([, host]) => host !== API_HOST)
    .map(([address]) => address);
}

describe('documented API addresses', () => {
  it('recognizes the addresses that do not answer and leaves the rest alone', () => {
    expect(wrongApiHosts('curl https://emiliaprotocol.ai/api/health')).toHaveLength(1);
    expect(wrongApiHosts('curl https://emiliaprotocol.com/api/health')).toHaveLength(1);
    expect(wrongApiHosts('EP_BASE=<span class="s">"https://emiliaprotocol.ai"</span>')).toHaveLength(1);
    expect(wrongApiHosts("endpoint: 'https://emiliaprotocol.ai',")).toHaveLength(1);

    expect(wrongApiHosts('curl https://www.emiliaprotocol.ai/api/health')).toEqual([]);
    expect(wrongApiHosts('export EP_BASE="https://www.emiliaprotocol.ai"')).toEqual([]);
    expect(wrongApiHosts('"type": "https://emiliaprotocol.ai/errors/not_found"')).toEqual([]);
  });

  it('name the host that serves the API in every document and page', () => {
    const files = globSync([
      '*.{md,yaml}',
      '{app,cli,components,docs,examples,integrations,mcp-server,packages,public,sdks,skills}/**/*.{html,json,md,tsx,yaml,yml}',
      'public/.well-known/*.json',
    ], {
      cwd: ROOT,
      // A changelog may quote an address that used to be wrong.
      exclude: ['**/node_modules/**', '**/CHANGELOG.md'],
    });
    for (const file of ['docs/operations/DISASTER_RECOVERY_RUNBOOK.md', 'public/quickstart.html', 'public/.well-known/ep-trust.json']) {
      expect(files).toContain(file);
    }

    const wrong = files.flatMap((file) => wrongApiHosts(read(file)).map((address) => `${file}: ${address}`));
    expect(wrong).toEqual([]);
  });

  it.each(['openapi.yaml', 'docs/api/govguard-v1.yaml'])('%s lists that host as its production server', (file) => {
    const { servers } = YAML.parse(read(file)) as { servers: Array<{ url: string; description: string }> };
    const production = servers.filter(({ description }) => /production/i.test(description));
    expect(production.map(({ url }) => url)).toEqual([`https://${API_HOST}`]);
  });
});
