// SPDX-License-Identifier: Apache-2.0
// Generated from vendor-v3.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// Offline MCP fixture. One authenticated company session and one operation per instance.
import { isDeepStrictEqual } from 'node:util';
import { pathToFileURL } from 'node:url';
import { createEg1Harness, createGate } from '../../packages/gate/dist/index.js';
import { createSyntheticPoppyApprovalFixture } from './approval-fixture.mjs';
import { buildPoppyAction } from './evidence.mjs';
export const key = 'personalagentprotocol.org/approval';
export const headers = { 'Poppy-Version': '1.1', 'Poppy-Extensions': '"operations";v="3"' };
const issuer = 'https://shop.example';
const at = Date.parse('2026-10-12T18:00:30Z');
const selector = { protocol: 'poppy', tool: 'pay_vendor' };
const retry = () => ({ status: 503, headers: { 'Retry-After': '5' } });
export async function vendorDemo({ staff = (_id, _terms) => undefined, loseReply = false, clock = () => at } = {}) {
    const terms = { vendor: 'Oak', destination: 'account-17', amount: '25000.00', currency: 'USD' };
    const op = { operation_id: 'pay_17', revision: 'rev_7x', terms,
        summary: 'Pay Oak USD 25,000.00 to account-17.', expires_at: '2026-10-12T18:05:00Z' };
    // Preserve the opaque wire revision in the signed terms of the legacy internal model.
    const local = { ...op, state: 'proposed', revision: 1, user_approval_required: true,
        terms: { ...terms, wire_revision: op.revision } };
    const fixture = await createSyntheticPoppyApprovalFixture({ operation: local });
    const action = buildPoppyAction(local, fixture.owner, issuer);
    const h = createEg1Harness({ action, now: clock, idPrefix: 'vendor-v3' });
    const gate = createGate({ manifest: { '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
            actions: [{ id: 'vendor-payment', action_type: action.action_type, receipt_required: true,
                    risk: 'high', assurance_class: 'class_a', match: selector,
                    execution_binding: { required_fields: Object.keys(action) } }] },
        trustedKeys: [h.publicKey], approverKeys: h.approverKeys, rpId: h.rpId,
        allowedOrigins: h.allowedOrigins, allowEphemeralStore: true, now: clock });
    const result = (fields, text, isError = true) => ({ isError, structuredContent: structuredClone(fields), content: [{ type: 'text', text }] });
    const required = () => result({ operation: op }, 'Approval required. ' + op.summary);
    const decline = () => result({ error: 'approval_declined', operation_id: op.operation_id,
        revision: op.revision, reason: 'The company cannot authorize this payment.' }, 'Payment was not made.');
    let busy = false, debits = 0;
    let done;
    const params = { name: selector.tool, arguments: structuredClone(terms) };
    const approval = { operation_id: op.operation_id, revision: op.revision, approver: 'user' };
    async function call(input, evidence = fixture.evidence) {
        const a = input._meta?.[key];
        if (input.name !== selector.tool || !isDeepStrictEqual(input.arguments, terms))
            return result({ error: 'invalid_arguments' }, 'This fixture handles one specific order.');
        if (a?.operation_id !== op.operation_id || a.revision !== op.revision)
            return required();
        if (done)
            return structuredClone(done);
        if (busy)
            return retry();
        if (a.approver !== 'user' || clock() >= Date.parse(op.expires_at))
            return decline();
        busy = true;
        let entered = false;
        try {
            const proof = await fixture.verifier.verify({ ...fixture.request, evidence });
            if (!proof.satisfied || proof.action_digest !== fixture.evidence.action_digest)
                return decline();
            const receipt = h.mint({ outcome: 'allow_with_signoff', extra: { canonical_action: action } });
            const outcome = await gate.run({ selector, receipt, observedAction: action }, async () => {
                // Only this approver is pinned by the fixture. No agent-supplied identity is trusted.
                if (staff('approver:123', structuredClone(terms)) !== true ||
                    !(clock() < Date.parse(op.expires_at)))
                    return false;
                entered = true;
                debits++;
                return true;
            });
            if (!entered)
                return decline();
            if (!outcome.ok || loseReply)
                return retry();
            done = result({ payment: 'accepted' }, 'The mock provider accepted the payment.', false);
            return structuredClone(done);
        }
        catch {
            return entered ? retry() : decline();
        }
        finally {
            if (!entered || done)
                busy = false;
        }
    }
    return { call, params, approved: { ...params, _meta: { [key]: approval } }, count: () => debits };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    for (const allowed of [true, false, undefined]) {
        const demo = await vendorDemo({ staff: () => allowed });
        console.log(headers, await demo.call(demo.params), await demo.call(demo.approved), { payments: demo.count() });
    }
}
