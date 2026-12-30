// SPDX-License-Identifier: Apache-2.0
//
// Receipt Required conformance — the badge is EARNED, not asserted. CI runs the
// conformance harness against the three canonical example servers and the
// published Action Risk Manifest; if any vector regresses, the build fails and
// the RR-1 badge claim is no longer true.

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { receiptRequiredConformance } from '../packages/require-receipt/index.js';
import { actionForCall, makeGuardedServer, signAction } from '../examples/mcp/_kit.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(resolve(HERE, '../public/.well-known/agent-actions.json'), 'utf8'));

const TARGETS = [
  ['release_payment', 'payment.release'],
  ['delete_repo', 'github.repo.delete'],
  ['deploy_production', 'deploy.production'],
  ['run_destructive_sql', 'database.destructive_sql'],
  ['export_customer_data', 'saas.data_export'],
];

describe('Receipt Required conformance — example servers earn level RR-1', () => {
  for (const [tool, action] of TARGETS) {
    it(`${tool}: RR-1 (challenge -> runs -> replay refused -> forged refused)`, async () => {
      const req = manifest.actions.find((a) => a.match?.protocol === 'mcp' && a.match?.tool === tool);
      const args = tool === 'release_payment'
        ? { amount_minor: 8200000, currency: 'USD', vendor: 'Acme Industrial LLC', destination: 'acct_new_4471' }
        : { demo: true };
      const boundAction = actionForCall(tool, action, args);
      const report = await receiptRequiredConformance({
        dispatch: makeGuardedServer({ tool }),
        tool,
        args,
        action: boundAction,
        issueReceipt: () => signAction(boundAction, {
          approver: 'ep:approver:conformance-test',
          quorum: req?.quorum,
        }),
        manifest,
      });
      expect(report.checks.manifest_valid).toBe(true);
      expect(report.checks.challenge_on_missing).toBe(true);
      expect(report.checks.runs_on_valid).toBe(true);
      expect(report.checks.replay_refused).toBe(true);
      expect(report.checks.forged_refused).toBe(true);
      expect(report.passed).toBe(true);
      expect(report.level).toBe('RR-1');
    });
  }

  it('REGRESSION: a tool the manifest does not list is refused, and a harmless one is listed', async () => {
    let calls = 0;
    const callTool = makeGuardedServer({ tool: 'release_payment', perform: async () => { calls += 1; return {}; } });
    for (const name of ['relase_payment', 'RELEASE_PAYMENT', '', undefined]) {
      const refused = await callTool(name as string, { amount_minor: 1 });
      expect(refused.status).toBe(403);
      expect(refused.body.rejected.reason).toBe('action_not_in_manifest');
      expect(refused.body.ran).toBeUndefined();
    }
    expect(calls).toBe(0);
    const harmless = await callTool('search_payments', {});
    expect(harmless).toMatchObject({ status: 200, body: { ran: true } });
  });
});
