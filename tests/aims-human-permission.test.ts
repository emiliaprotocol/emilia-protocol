// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';

it('checks the supplier decision for each grant and buyer approval case', () => {
  const base = new URL('../examples/aims-human-permission/', import.meta.url);
  const output = execFileSync(process.execPath, [fileURLToPath(new URL('lab.mjs', base))], {
    encoding: 'utf8',
    timeout: 15000,
  });
  expect(output.trim()).toBe(readFileSync(new URL('results.txt', base), 'utf8').trim());
}, 20000);
