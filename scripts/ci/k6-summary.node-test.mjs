// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { summary } from './k6-summary.mjs';

function workspace(t) {
  const path = mkdtempSync(join(tmpdir(), 'ep-k6-'));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
}
const point = (metric, value, route = 'trust_evaluate', stage = 'smoke') =>
  JSON.stringify({ type: 'Point', metric, data: { value, tags: { route, stage } } });

test('reads JSON lines, isolates each smoke route and excludes warmup and setup', t => {
  const dir = workspace(t);
  writeFileSync(join(dir, 'k6-smoke-results.json'), [
    '{"type":"Metric","metric":"http_req_duration"}',
    point('http_req_duration', 99000, 'trust_evaluate', 'warmup'),
    point('http_req_duration', 99000, 'setup'),
    point('http_req_duration', 5000),
    point('http_req_duration', 1000),
    point('http_req_waiting', 500),
    point('http_req_duration', 15, 'handshake_create'),
    point('http_req_failed', 0), point('http_req_failed', 1),
    point('http_req_failed', 0, 'handshake_create'),
  ].join('\n'));
  const out = summary(dir);
  assert.ok(out.includes('trust_evaluate | Request duration | 2 | 4800.00 | 4960.00'));
  assert.ok(out.includes('trust_evaluate | Wait for first byte | 1 | 500.00 | 500.00'));
  assert.ok(out.includes('handshake_create | Request duration | 1 | 15.00 | 15.00'));
  assert.ok(out.includes('handshake_create | Wait for first byte | 0 | — | —'));
  assert.ok(out.includes('trust_evaluate failed HTTP requests — 1/2'));
  assert.ok(out.includes('handshake_create failed HTTP requests — 0/1'));
});

test('distinguishes missing files, zero latency and an interrupted last record', t => {
  const dir = workspace(t);
  assert.match(summary(dir), /No smoke results/);
  writeFileSync(join(dir, 'k6-smoke-results.json'), point('http_req_duration', 0) + '\n{"data":');
  const out = summary(dir);
  assert.ok(out.includes('1 | 0.00 | 0.00'));
  assert.match(out, /Unreadable records — 1/);
  assert.doesNotMatch(out, /0\/0|NaN/);
});

test('reads the compact staircase summary and prints only numeric measurements', t => {
  const dir = workspace(t);
  mkdirSync(join(dir, 'tests/k6'), { recursive: true });
  writeFileSync(join(dir, 'k6-staircase-results.json'), 'unrelated raw stream');
  assert.doesNotMatch(summary(dir), /Staircase/);
  const target = join(dir, 'tests/k6/staircase-results.json');
  writeFileSync(target, '{"slos":{"handshake_create_p95_ms":123.45}}');
  assert.match(summary(dir), /123\.45 ms/);
  writeFileSync(target, '{"slos":{"handshake_create_p95_ms":"untrusted data"}}');
  assert.match(summary(dir), /informational\) — unavailable/);
  assert.doesNotMatch(summary(dir), /untrusted/);
});

test('workflow runs the summary command even on a failed smoke test', t => {
  const workflow = readFileSync(new URL('../../.github/workflows/k6.yml', import.meta.url), 'utf8');
  assert.match(workflow, /Annotate with summary\s+if: always\(\)\s+run: node scripts\/ci\/k6-summary\.mjs >> "\$GITHUB_STEP_SUMMARY"/);
  const script = fileURLToPath(new URL('k6-summary.mjs', import.meta.url));
  const output = execFileSync(process.execPath, [script], { cwd: workspace(t), encoding: 'utf8' });
  assert.match(output, /No smoke results/);
});
