// SPDX-License-Identifier: Apache-2.0
// Generated from adverse-determination.test.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
const demo = fileURLToPath(new URL('./adverse-determination.mjs', import.meta.url));
test('adverse-determination demo verifies, relies once, and refuses replay, tamper, and blind retry', () => {
    // FAST=1 skips the screen-recording pauses.
    const result = spawnSync(process.execPath, [demo], { encoding: 'utf8', env: { ...process.env, FAST: '1' } });
    // The demo names a failed invariant on stdout, and Node can print a module
    // warning on stderr, so report both streams.
    assert.equal(result.status, 0, `${result.stdout}${result.stderr}`);
    assert.match(result.stdout, /ok: false\s+reasons: adverse_reviewer_required/);
    assert.match(result.stdout, /verifyTrustReceipt\(\.\.\.\)\s+→ valid\b/);
    assert.match(result.stdout, /evaluateReliance\(\.\.\.\)\s+→ rely\n/);
    assert.match(result.stdout, /verifyDavinciPasReviewBinding\(\.\.\.\)\s+→ valid: true/);
    assert.match(result.stdout, /valid: false\s+replay_refused/);
    assert.match(result.stdout, /evaluateReliance\(\.\.\.\)\s+→ do_not_rely_already_consumed/);
    assert.match(result.stdout, /claim_response_digest_mismatch/);
    assert.match(result.stdout, /caid_mismatch/);
    assert.match(result.stdout, /ok: false\s+reason: effect_indeterminate/);
    assert.match(result.stdout, /blind retry\s+→ ok: false\s+reason: operation_already_committed/);
    assert.match(result.stdout, /determinations written: 1\n/);
    assert.match(result.stdout, /admissible\(rely\): 1 \| refused: 1 \| drift: 0/);
});
