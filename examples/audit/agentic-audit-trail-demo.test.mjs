// SPDX-License-Identifier: Apache-2.0
// Generated from agentic-audit-trail-demo.test.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const demo = fileURLToPath(new URL('./agentic-audit-trail-demo.mjs', import.meta.url));
test('audit-trail demo allows two authorized actions, refuses three, and re-performs with zero drift', () => {
    const result = spawnSync(process.execPath, [demo], { encoding: 'utf8' });
    assert.equal(result.status, 0, `${result.stdout}${result.stderr}`);
    assert.match(result.stdout, /PROLOGUE — read\.balance .*→ PASSED THROUGH/);
    assert.match(result.stdout, /ACT 1 .*payment\.release .*class_a\)\s+→ ALLOWED, executed/);
    assert.match(result.stdout, /ACT 2 .*infra\.delete_production_db.*2-of-2 humans\)\s+→ ALLOWED, executed/);
    assert.match(result.stdout, /ACT 3 .*NO receipt\s+→ REFUSED 428/);
    assert.match(result.stdout, /ACT 4 .*rcpt_demo_001\s+→ REFUSED \(replay_refused\)/);
    assert.match(result.stdout, /ACT 5 .*rcpt_demo_003 .*→ REFUSED \(receipt_rejected:/);
    assert.match(result.stdout, /ACT 6 .*population 5, 0 exceptions/);
    assert.match(result.stdout, /AUDITOR RE-PERFORMANCE: chain OK, 3 receipts re-verified, 0 drift/);
    assert.match(result.stdout, /tampered exhibit rcpt_demo_003 independently FAILED re-verification/);
});
