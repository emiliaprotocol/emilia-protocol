// SPDX-License-Identifier: Apache-2.0
//
// A guard hands its option `audience` on to require-receipt. A require-receipt from before
// the audience rule ignores the option, while the operator believes that it counts. So a
// guard imports `pinnedAudience`, which came with the rule, and does not start without it.
// The version ranges of these three guards still admit a release from before the rule.

import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import * as requireReceipt from '../packages/require-receipt/index.js';

const ROOT = resolve(import.meta.dirname, '..');
const CURRENT = pathToFileURL(resolve(ROOT, 'packages/require-receipt/index.js')).href;
const EXPORTS = Object.keys(requireReceipt).filter((name) => name !== 'default');

/** Start a guard in a fresh Node, beside a require-receipt that offers these exports. */
function start(folder: string, entry: string, offered: string[]): string {
  const place = mkdtempSync(join(tmpdir(), 'ep-guard-start-'));
  try {
    cpSync(resolve(ROOT, folder), place, { recursive: true });
    const beside = join(place, 'node_modules', '@emilia-protocol', 'require-receipt');
    mkdirSync(beside, { recursive: true });
    writeFileSync(join(beside, 'package.json'), '{"type":"module","exports":"./index.js"}');
    writeFileSync(join(beside, 'index.js'), `export { ${offered.join(', ')} } from ${JSON.stringify(CURRENT)};\n`);
    const { status, stderr } = spawnSync(process.execPath, [
      '--input-type=module', '-e', `await import(${JSON.stringify(pathToFileURL(join(place, entry)).href)});`,
    ], { encoding: 'utf8' });
    return status === 0 ? 'starts' : stderr;
  } finally {
    rmSync(place, { recursive: true, force: true });
  }
}

describe('a guard that takes `audience`', () => {
  it.each([
    ['packages/grpc-guard', 'index.mjs'],
    ['packages/gateway-authz', 'index.mjs'],
    ['receipt-required-pr-kit', 'example-dangerous-action.js'],
  ])('%s starts only beside a require-receipt that knows the rule', (folder, entry) => {
    expect(start(folder, entry, EXPORTS)).toBe('starts');
    expect(start(folder, entry, EXPORTS.filter((name) => name !== 'pinnedAudience')))
      .toContain("does not provide an export named 'pinnedAudience'");
  });
});
