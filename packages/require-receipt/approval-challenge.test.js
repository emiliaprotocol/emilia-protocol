// SPDX-License-Identifier: Apache-2.0
// Generated from approval-challenge.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// The answer 428 says in `required` what has to be approved. A client hands that object
// to beginReceiptApproval as it came. Four of its members are sent on: `action`,
// `action_hash`, `required_fields` and `caid_selector`. A member under any other name
// than those the answers have is refused, before anything is sent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as requireReceipt from './index.js';
// The single-file gate and the edge handler are built from the same source.
import * as singleFile from './dist/emilia-gate.mjs';
import * as edge from './dist/edge.js';
const { approvalActionHash } = requireReceipt;
const AUTHORIZATION = {
    authorization_endpoint: 'https://approve.example.test/api/v1/approvals', flow: 'EP-APPROVAL-v1',
};
const ACTION = {
    action_type: 'payment.release',
    amount_usd: 200,
    currency: 'USD',
    payment_instruction_id: 'payment:bike:0001',
    beneficiary_account_hash: `sha256:${'a'.repeat(64)}`,
    counterparty_name: 'Bicycle Shop',
    action_caid: `canactid:1:payment.release.1:jcs-sha256:${'A'.repeat(43)}`,
};
const REQUIRED_FIELDS = [
    'action_type', 'amount_usd', 'currency', 'payment_instruction_id', 'beneficiary_account_hash',
];
const FULL = {
    authorization: AUTHORIZATION, requiredFields: REQUIRED_FIELDS, caidSelector: { field: 'action_caid' },
};
const PROJECTED = { method: 'POST', url: 'https://pay.example.test/release', headers: {} };
/** What the middleware answers, reduced to the JSON a client reads. */
function middleware(source, options, request = { headers: {}, body: {} }) {
    let answer;
    const response = { setHeader() { }, status: () => ({ json(body) { answer = body; } }) };
    source.requireEmiliaReceipt({ action: 'payment.release', ...options })(request, response, () => {
        throw new Error('the route must not open');
    });
    return JSON.parse(JSON.stringify(answer));
}
const wire = (answer) => JSON.parse(JSON.stringify(answer));
const notAReceipt = { headers: {}, body: { emilia_receipt: { '@version': 'EP-RECEIPT-v1' } } };
/** Every form of the answer, with whether it names the digest and the CAID member. */
const ANSWERS = [
    ...[['package', requireReceipt], ['single file', singleFile]].flatMap(([name, source]) => [
        [`${name}: requireEmiliaReceipt, 428`, async () => middleware(source, { ...FULL, statusCode: 428 }), { hash: false, caid: true }],
        [`${name}: requireEmiliaReceipt, 402`, async () => middleware(source, FULL), { hash: false, caid: true }],
        [`${name}: requireEmiliaReceipt, no CAID member asked for`, async () => (middleware(source, { ...FULL, statusCode: 428, caidSelector: undefined })), { hash: false, caid: false }],
        [`${name}: requireEmiliaReceipt, after a receipt it refused`, async () => (middleware(source, { ...FULL, statusCode: 428 }, notAReceipt)), { hash: false, caid: true }],
        [`${name}: makeReceiptGate`, async () => wire((await source.makeReceiptGate({ action: 'payment.release', ...FULL }).check(null, { observedAction: ACTION })).body), { hash: true, caid: true }],
        [`${name}: makeReceiptGate, after a receipt it refused`, async () => wire((await source.makeReceiptGate({ action: 'payment.release', ...FULL })
                .run(notAReceipt.body.emilia_receipt, { observedAction: ACTION }, () => { throw new Error('nothing may run'); })).body), { hash: true, caid: true }],
        [`${name}: receiptChallenge with every option`, async () => wire(source.receiptChallenge('payment.release', 'why', {
                ...FULL,
                status: 428,
                actionHash: approvalActionHash(ACTION),
                manifestUrl: '/.well-known/agent-action-control.json',
                acceptableIssuers: ['issuer'],
                assuranceClass: 'class_a',
                quorum: { required: false },
                maxAgeSec: 900,
            })), { hash: true, caid: true }],
    ]),
    ['edge handler, action projected', async () => wire((await edge.createReceiptRequiredEdgeHandler({
            action: 'payment.release', ...FULL, projectAction: () => ACTION, verifyReceipt: () => ({ ok: false }),
            manifestUrl: 'https://pay.example.test/.well-known/agent-action-control.json', assuranceClass: 'class_a', maxAgeSec: 900,
        })(PROJECTED)).body), { hash: true, caid: true }],
    ['edge handler, digest pinned, no CAID member asked for', async () => wire((await edge.createReceiptRequiredEdgeHandler({
            action: 'payment.release', ...FULL, caidSelector: undefined, actionHash: approvalActionHash(ACTION), verifyReceipt: () => ({ ok: false }),
        })(PROJECTED)).body), { hash: true, caid: false }],
];
/** Ask for an approval. Answers with what was sent, or with the reason nothing was. */
async function ask(challenge, options = {}) {
    let sent;
    const pending = {
        request_id: `apr_${'a'.repeat(32)}`,
        status: 'pending',
        poll_token: `apt_${'b'.repeat(48)}`,
        expires_at: '2027-01-01T00:00:00Z',
        approval_url: 'https://approve.example.test/signoff/1',
    };
    try {
        await requireReceipt.beginReceiptApproval({
            authorization: AUTHORIZATION,
            trustedAuthorization: AUTHORIZATION,
            challenge,
            action: ACTION,
            approver_id: 'approver@example.test',
            idempotency_key: 'approval-request-0001',
            requesterAuthorization: 'Bearer ept_live_0123456789',
            fetchImpl: (async (_url, init) => {
                sent = JSON.parse(init.body);
                return new Response(JSON.stringify(pending), { status: 201, headers: { 'content-type': 'application/json' } });
            }),
            ...options,
        });
    }
    catch (error) {
        assert.equal(sent, undefined, 'a refusal comes before anything is sent');
        return { reason: error.message };
    }
    return { sent };
}
for (const [name, answer, { hash, caid }] of ANSWERS) {
    test(`${name}: its \`required\` is taken as it came`, async () => {
        const { required } = await answer();
        assert.equal(typeof required.action_hash === 'string', hash, 'the premise: whether the answer names the digest');
        assert.equal(required.caid_selector !== null, caid, 'the premise: whether the answer names the CAID member');
        const { sent, reason } = await ask(required, { authorization: required.authorization });
        assert.equal(reason, undefined);
        assert.deepEqual(sent.challenge, {
            action: 'payment.release',
            action_hash: approvalActionHash(ACTION),
            required_fields: REQUIRED_FIELDS,
            ...(caid ? { caid_selector: { field: 'action_caid' } } : {}),
        });
        assert.deepEqual(sent.action, ACTION);
    });
    test(`${name}: a digest of another action is refused`, async () => {
        const { required } = await answer();
        assert.deepEqual(await ask({ ...required, action_hash: approvalActionHash({ ...ACTION, amount_usd: 201 }) }), { reason: 'action_hash_mismatch' });
    });
}
const CLOSED = { action: 'payment.release', required_fields: REQUIRED_FIELDS, caid_selector: { field: 'action_caid' } };
test('the four members alone are enough, and without a digest it is computed from the action', async () => {
    for (const given of [{}, { action_hash: null }, { action_hash: undefined }, { action_hash: approvalActionHash(ACTION) }]) {
        const { sent, reason } = await ask({ ...CLOSED, ...given });
        assert.equal(reason, undefined);
        assert.equal(sent.challenge.action_hash, approvalActionHash(ACTION));
    }
});
test('a digest that is given must be one, and must fit the action', async () => {
    for (const action_hash of ['', 'sha256:', approvalActionHash(ACTION).toUpperCase(), approvalActionHash(ACTION).slice(7), [approvalActionHash(ACTION)], 7, false, {}]) {
        assert.deepEqual(await ask({ ...CLOSED, action_hash }), { reason: 'challenge_action_hash_invalid' }, JSON.stringify(action_hash));
    }
    assert.deepEqual(await ask({ ...CLOSED, action_hash: `sha256:${'0'.repeat(64)}` }), { reason: 'action_hash_mismatch' });
    // The digest covers the whole action, also the members that no field list names.
    assert.deepEqual(await ask({ ...CLOSED, action_hash: approvalActionHash(ACTION) }, { action: { ...ACTION, counterparty_name: 'Somebody Else' } }), { reason: 'action_hash_mismatch' });
});
test('a member under a name that no answer has is refused', async () => {
    const required = middleware(requireReceipt, { ...FULL, statusCode: 428 }).required;
    for (const name of ['policy', 'approver_id', 'action_caid', 'flow', 'authorization_endpoint', 'required', 'rejected', 'Action', 'action_hash ', 'requiredFields', 'constructor', '']) {
        for (const challenge of [required, CLOSED]) {
            assert.deepEqual(await ask({ ...challenge, [name]: null }), { reason: 'challenge_not_closed' }, name);
        }
    }
    assert.deepEqual(await ask({ ...CLOSED, [Symbol('policy')]: 1 }), { reason: 'challenge_not_closed' });
    assert.deepEqual(await ask(Object.defineProperty({ ...CLOSED }, 'policy', { value: 1 })), { reason: 'challenge_not_closed' });
    assert.deepEqual(await ask(JSON.parse(`{"__proto__":{},${JSON.stringify(CLOSED).slice(1)}`)), { reason: 'challenge_not_closed' });
    // The whole answer is not the challenge. Its member `required` is.
    assert.deepEqual(await ask(middleware(requireReceipt, { ...FULL, statusCode: 428 })), { reason: 'challenge_not_closed' });
});
test('an answer that does not say what to approve is refused', async () => {
    const unnamed = middleware(requireReceipt, { ...FULL, statusCode: 428, requiredFields: undefined }).required;
    assert.equal(unnamed.required_fields, null);
    assert.deepEqual(await ask(unnamed), { reason: 'required_fields_invalid' });
    assert.deepEqual(await ask({ ...CLOSED, action: null }), { reason: 'challenge_action_invalid' });
    for (const caid_selector of ['action_caid', {}, false, [], '']) {
        assert.deepEqual(await ask({ ...CLOSED, caid_selector }), { reason: 'caid_selector_invalid' }, JSON.stringify(caid_selector));
    }
    for (const challenge of [null, undefined, 'payment.release', [CLOSED]]) {
        assert.deepEqual(await ask(challenge), { reason: 'challenge_invalid' });
    }
});
test('an answer that sends the caller to another endpoint than the pinned one is refused', async () => {
    const elsewhere = { ...AUTHORIZATION, authorization_endpoint: 'https://elsewhere.example.test/api/v1/approvals' };
    const required = middleware(requireReceipt, { ...FULL, statusCode: 428, authorization: elsewhere }).required;
    // The caller names its own endpoint, and the answer inside the challenge names another.
    assert.deepEqual(await ask(required), { reason: 'authorization_endpoint_not_pinned' });
    assert.deepEqual(await ask({ ...CLOSED, authorization: elsewhere }), { reason: 'authorization_endpoint_not_pinned' });
    assert.deepEqual(await ask({ ...CLOSED, authorization: 'https://approve.example.test/api/v1/approvals' }), { reason: 'authorization_endpoint_not_pinned' });
    // An answer that names none leaves the pinned endpoint as it is.
    assert.equal((await ask({ ...CLOSED, authorization: null })).reason, undefined);
});
test('when the service refuses, the error has its status and its own code', async () => {
    const source = requireReceipt;
    const answers = [
        ['a problem', () => Response.json({ status: 403, code: 'approval_request_permission_required' }, { status: 403 }), '403:approval_request_permission_required'],
        ['a problem by its own content type', () => new Response('{"code":"second_approver_required"}', {
                status: 422, headers: { 'content-type': 'application/problem+json; charset=utf-8' },
            }), '422:second_approver_required'],
        ['no code', () => Response.json({ detail: 'down' }, { status: 503 }), '503'],
        ['no body', () => new Response(null, { status: 502 }), '502'],
        ['a page', () => new Response('<html>code</html>', { status: 500, headers: { 'content-type': 'text/html' } }), '500'],
        // Text of the service never gets further than a plain name.
        ...['has space', 'line\nbreak', 'Upper', '', 'x'.repeat(65), 7, null, ['a']].map((code) => ([`the code ${JSON.stringify(code)}`, () => Response.json({ code }, { status: 400 }), '400'])),
        ['two codes', () => new Response('{"code":"a","code":"b"}', { status: 400, headers: { 'content-type': 'application/json' } }), '400'],
        ['a long answer', () => Response.json({ code: 'a', filler: 'x'.repeat(1024 * 1024) }, { status: 400 }), '400'],
    ];
    for (const [name, answer, said] of answers) {
        const pinned = { authorization: AUTHORIZATION, trustedAuthorization: AUTHORIZATION, fetchImpl: async () => answer() };
        await assert.rejects(source.beginReceiptApproval({
            ...pinned, challenge: { action: 'payment.release', required_fields: REQUIRED_FIELDS }, action: ACTION,
            approver_id: 'approver@example.test', idempotency_key: 'idem_0123456789abcdef', requesterAuthorization: 'Bearer ept_live_0123456789',
        }), { message: `approval_request_failed:${said}` }, name);
        await assert.rejects(source.pollReceiptApproval({
            ...pinned, request_id: `apr_${'0'.repeat(32)}`, poll_token: `apt_${'0'.repeat(48)}`,
        }), { message: `approval_poll_failed:${said}` }, name);
    }
});
