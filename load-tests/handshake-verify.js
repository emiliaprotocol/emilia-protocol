// Generated from handshake-verify.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * Load Test: Handshake Verification
 *
 * Tests POST /api/handshake/{id}/verify. A handshake can be verified once, so every
 * iteration starts one of its own. Only the verification is measured.
 * SLO targets: p50 < 80ms, p95 < 200ms, p99 < 400ms, error rate < 1%
 *
 * Usage:
 *   EP_BASE_URL=https://your-ep.example.com EP_API_KEY=sk-... k6 run handshake-verify.js
 *
 * @license Apache-2.0
 */
import { check, sleep } from 'k6';
import { Trend, Rate, Counter } from 'k6/metrics';
import { standardStages, SLO, createHandshake, presentBothParties, verifyHandshake, wasAccepted, } from './config.js';
// ── Custom metrics ───────────────────────────────────────────────────────────
const verifyDuration = new Trend('ep_handshake_verify_duration', true);
const verifyErrors = new Rate('ep_handshake_verify_errors');
const verifyCount = new Counter('ep_handshake_verify_total');
// ── k6 options ───────────────────────────────────────────────────────────────
const PEAK_VUS = 50;
export const options = {
    stages: standardStages(PEAK_VUS),
    thresholds: {
        ep_handshake_verify_duration: [
            `p(50)<${SLO.handshakeVerify.p50}`,
            `p(95)<${SLO.handshakeVerify.p95}`,
            `p(99)<${SLO.handshakeVerify.p99}`,
        ],
        ep_handshake_verify_errors: [`rate<${SLO.errorRate}`],
        http_req_failed: [`rate<${SLO.errorRate}`],
    },
};
// ── Test function ────────────────────────────────────────────────────────────
export default function handshakeVerify() {
    const handshake = createHandshake();
    if (handshake.error) {
        console.error(handshake.error);
        verifyErrors.add(1);
        return;
    }
    presentBothParties(handshake.id);
    const res = verifyHandshake(handshake);
    verifyDuration.add(res.timings.duration);
    verifyCount.add(1);
    const passed = check(res, {
        'handshake is accepted': wasAccepted,
        'response time < 400ms': (r) => r.timings.duration < SLO.handshakeVerify.p99,
    });
    verifyErrors.add(passed ? 0 : 1);
    sleep(0.1);
}
// ── Summary ──────────────────────────────────────────────────────────────────
/**
 * @param {{metrics: Object<string, {values?: Record<string, *>}>}} data - k6 run summary
 */
export function handleSummary(data) {
    const p50 = data.metrics.ep_handshake_verify_duration?.values?.['p(50)'] || 'N/A';
    const p95 = data.metrics.ep_handshake_verify_duration?.values?.['p(95)'] || 'N/A';
    const p99 = data.metrics.ep_handshake_verify_duration?.values?.['p(99)'] || 'N/A';
    const errRate = data.metrics.ep_handshake_verify_errors?.values?.rate || 0;
    const summary = `
╔══════════════════════════════════════════════════════════════╗
║            HANDSHAKE VERIFY — LOAD TEST RESULTS             ║
╠══════════════════════════════════════════════════════════════╣
║  Metric        Actual       SLO Target      Status          ║
║  ─────────     ─────────    ──────────      ──────          ║
║  p50           ${String(Math.round(p50)).padEnd(12)} < ${String(SLO.handshakeVerify.p50 + 'ms').padEnd(13)} ${p50 < SLO.handshakeVerify.p50 ? 'PASS' : 'FAIL'}            ║
║  p95           ${String(Math.round(p95)).padEnd(12)} < ${String(SLO.handshakeVerify.p95 + 'ms').padEnd(13)} ${p95 < SLO.handshakeVerify.p95 ? 'PASS' : 'FAIL'}            ║
║  p99           ${String(Math.round(p99)).padEnd(12)} < ${String(SLO.handshakeVerify.p99 + 'ms').padEnd(13)} ${p99 < SLO.handshakeVerify.p99 ? 'PASS' : 'FAIL'}            ║
║  Error rate    ${String((errRate * 100).toFixed(2) + '%').padEnd(12)} < ${String((SLO.errorRate * 100) + '%').padEnd(14)}${errRate < SLO.errorRate ? 'PASS' : 'FAIL'}            ║
╚══════════════════════════════════════════════════════════════╝
`;
    return {
        stdout: summary,
        'handshake-verify-results.json': JSON.stringify(data, null, 2),
    };
}
