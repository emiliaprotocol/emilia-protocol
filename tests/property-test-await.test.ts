// SPDX-License-Identifier: Apache-2.0

import { readFileSync, readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';

// fast-check 5 runs every property asynchronously: fc.assert returns a promise
// even when the predicate is synchronous. A call that nobody awaits lets its
// test pass before the property has been checked.
describe('property tests wait for fast-check', () => {
  it('reports a failing synchronous predicate only through the returned promise', async () => {
    const outcome = fc.assert(fc.property(fc.integer(), () => false), { numRuns: 1 });
    await expect(outcome).rejects.toThrow('Property failed');
  });

  it('awaits or returns every fc.assert call in the test tree', () => {
    const files = readdirSync('tests', { recursive: true, encoding: 'utf8' })
      .filter((file) => /\.[cm]?[jt]sx?$/u.test(file));
    let calls = 0;
    const unawaited: string[] = [];
    for (const file of files) {
      readFileSync(`tests/${file}`, 'utf8').split('\n').forEach((line, index) => {
        if (!/^\s*(?:(?:await|return)\s+)?fc\.assert\(/u.test(line)) return;
        calls += 1;
        if (/^\s*fc\.assert\(/u.test(line)) unawaited.push(`tests/${file}:${index + 1}`);
      });
    }
    expect(calls).toBeGreaterThan(0);
    expect(unawaited).toEqual([]);
  });
});
