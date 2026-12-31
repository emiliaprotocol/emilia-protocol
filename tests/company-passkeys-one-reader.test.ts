// SPDX-License-Identifier: Apache-2.0
/**
 * A passkey of a company can be ended by a note in the audit log, because the
 * service may not change the table itself. That holds only while every reader
 * asks the one function that reads the table together with those notes:
 * noted() in lib/exchange/passkeys.ts. This test reads the sources.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = new URL('..', import.meta.url).pathname;
const sources = (folder: string): string[] => readdirSync(join(ROOT, folder), { withFileTypes: true }).flatMap((entry) => {
  const path = join(folder, entry.name);
  if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : sources(path);
  return /\.(ts|tsx|mts)$/.test(entry.name) && !/\.(test|d)\.[a-z]+$/.test(entry.name) ? [path] : [];
});
const text = (path: string) => readFileSync(join(ROOT, path), 'utf8');
const READER = 'lib/exchange/passkeys.ts';

describe('the passkeys of a company', () => {
  it('are read from the table in one place only', () => {
    const readers = ['app', 'lib'].flatMap(sources).filter((path) => /from\(\s*['"`]company_passkeys['"`]/.test(text(path)));
    expect(readers).toEqual([READER]);
    expect(text(READER).match(/from\(\s*['"`]company_passkeys['"`]/g)).toHaveLength(1);
    expect(text(READER)).toMatch(/const stored = \(company: string\) => db\(\)\.from\('company_passkeys'\)/);
  });
  it('and never without what was written down about them', () => {
    const uses = [...text(READER).matchAll(/(.{0,40})\bstored\(/g)].map(([, before]) => before);
    const direct = uses.filter((before) => !/const $/.test(before) && !/noted\([\w.]+, $/.test(before));
    expect(uses.length).toBeGreaterThan(5);
    expect(direct).toEqual([]);
  });
  it('are found by this test when somebody reads them another way', () => {
    // The two patterns above, tried on what they have to catch.
    expect(/from\(\s*['"`]company_passkeys['"`]/.test("supabase\n  .from( \"company_passkeys\")")).toBe(true);
    expect(/noted\([\w.]+, $/.test('await read(')).toBe(false);
  });
});
