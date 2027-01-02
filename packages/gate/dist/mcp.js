// @ts-nocheck
// SPDX-License-Identifier: Apache-2.0
/**
 * EMILIA Gate — MCP drop-in. The lowest-friction place to put the firewall:
 * agents already live at the MCP tool-call boundary, and a single wrapper turns
 * a dangerous MCP tool into a receipt-required one.
 *
 *   import { createTrustedActionFirewall } from '@emilia-protocol/gate';
 *   import { gateMcpTool } from '@emilia-protocol/gate/mcp';
 *   const gate = createTrustedActionFirewall({ trustedKeys: [ISSUER], store: sharedConsumptionStore });
 *
 *   // The MCP SDK passes on only the arguments that the schema names, so name _emilia_receipt too.
 *   server.tool('release_payment', schema, gateMcpTool(gate, {
 *     tool: 'release_payment', observedAction: (args) => payments.describe(args.payment_instruction_id),
 *   }, async (_args, _extra, payment) => payments.release(payment)));
 *
 * A guarded call with no valid, sufficiently-assured, non-replayed receipt
 * returns a structured MCP error (isError) carrying the Receipt-Required
 * challenge, so the agent knows to go get a human/quorum to authorize THIS exact
 * action. On success the tool runs and an execution proof + reliance packet are
 * attached under `_emilia`.
 *
 * A tool that the gate's manifest does not list is refused with
 * `action_not_in_manifest`. List harmless tools with `receipt_required: false`,
 * or build the gate with `unlistedActions: 'pass'`.
 *
 * Receipt resolution order (override with opts.receipt): args._emilia_receipt,
 * args.emilia_receipt, then a base64 string in args._emilia_receipt_b64.
 *
 * The gate compares `observedAction` with what the receipt signs. Give a function
 * that looks the action up in your own system. Without one, the tool's arguments
 * are compared, and those are what the agent says: each of them has to be signed, also
 * one that the manifest's list does not name. An argument that the approval never
 * mentions is refused (`execution_binding_failed`) and not handed to the tool.
 *
 * A function that builds its answer from the arguments passes on what the agent added.
 * Set `requireSignedFields: true` there, and leave out the receipt:
 * `({ _emilia_receipt, emilia_receipt, _emilia_receipt_b64, ...facts }) => ({ action_type: 'payment.release', ...facts })`.
 *
 * The tool gets what was compared as its third argument, after `args` and `extra`.
 * Act on that object. A tool that looks the action up once more can find another
 * one, which nobody approved.
 */
import { parseReceiptCarrier } from '@emilia-protocol/require-receipt';
import { assertCanonicalJson, isPlainObject } from './execution-binding.js';
/** The members of the arguments that can carry a receipt, in the order in which they are read. */
const RECEIPT_CARRIERS = ['_emilia_receipt', 'emilia_receipt', '_emilia_receipt_b64'];
/** The arguments without these members. What a member holds stays the same object. */
function without(args, names) {
    if (!args || typeof args !== 'object' || !names.some((name) => Object.hasOwn(args, name)))
        return args;
    const members = Object.getOwnPropertyDescriptors(args);
    for (const name of names)
        delete members[name];
    return Object.create(Object.getPrototypeOf(args), members);
}
/**
 * What Gate compares: a copy that nobody else holds. A member that is more than plain data, such
 * as an object of a class, has no value in it, because its copy would be another thing. Gate
 * refuses that member by its name, before the approval is used.
 */
function comparable(facts) {
    if (!isPlainObject(facts))
        return 'not a plain object';
    const copy = {};
    for (const name of Reflect.ownKeys(facts)) {
        const member = Object.getOwnPropertyDescriptor(facts, name);
        let value;
        try {
            assertCanonicalJson(member?.enumerable ? member.value : undefined);
            value = structuredClone(member?.value);
        }
        catch { /* more than plain data */ }
        Object.defineProperty(copy, name, { value, enumerable: true, configurable: true, writable: true });
    }
    return copy;
}
/** The receipt of a call, and the argument that carries it, as it was read, if one does. */
async function readReceipt(args, opts) {
    const asRead = (member) => { try {
        return structuredClone(member);
    }
    catch {
        return member;
    } };
    if (opts.receipt) {
        const receipt = await (typeof opts.receipt === 'function' ? opts.receipt(args) : opts.receipt);
        return { receipt, member: asRead(receipt), carrier: receipt && RECEIPT_CARRIERS.find((name) => args?.[name] === receipt) };
    }
    for (const carrier of RECEIPT_CARRIERS) {
        const member = args?.[carrier];
        if (!member)
            continue;
        if (carrier === '_emilia_receipt_b64')
            return { receipt: typeof member === 'string' ? parseReceiptCarrier(member) : null, member, carrier };
        const receipt = await member;
        return { receipt, member: asRead(receipt), carrier };
    }
    return { receipt: null };
}
/**
 * Wrap a single MCP tool handler so it runs only behind a passing gate check.
 * @param {object} gate     an EMILIA Gate (createGate/createTrustedActionFirewall)
 * @param {object} o
 * @param {string} [o.tool]   the MCP tool name (matched against the manifest)
 * @param {string} [o.protocol='mcp']
 * @param {string} [o.action] explicit action_type (else resolved by the manifest from {protocol,tool})
 * @param {object|function} [o.observedAction] the system-of-record facts to bind, or a function,
 *   also an async one, that looks them up. Left out, the tool args without the receipt are
 *   compared, and each of them has to be signed. An option that is there but empty is refused,
 *   like a lookup that finds nothing
 * @param {boolean} [o.requireSignedFields] also refuse a field of `observedAction` that the receipt
 *   does not sign and the manifest does not list. Set it when the facts come from the args
 * @param {object|function} [o.receipt] override receipt resolution. The args are then compared
 *   with everything in them, so give `observedAction` as well when the receipt travels in an
 *   argument of your own name, or when the tool needs an argument that you parsed
 * @param {function} handler the real tool implementation (args, extra, observedAction) => result;
 *   the third argument is the object that was compared, or a copy of it when the args were
 * @returns {function} a gated MCP tool handler
 */
export function gateMcpTool(gate, o = {}, handler) {
    if (!gate || typeof gate.run !== 'function')
        throw new Error('gateMcpTool requires an EMILIA Gate (with .run)');
    if (typeof handler !== 'function')
        throw new Error('gateMcpTool requires a tool handler function');
    const { tool, protocol = 'mcp', action } = o;
    if (!tool)
        throw new Error('gateMcpTool requires { tool }');
    const refused = (reason, body = null, status = 428, detail = undefined) => ({
        isError: true,
        content: [{
                type: 'text',
                // Gate's own 403 is a refusal that no receipt lifts; its challenge says what
                // has to change. A provider-entry guard may answer 403 without such a text.
                text: `EMILIA Gate refused "${tool}": ${reason}${detail ? ` (${detail})` : ''}. ${(status === 403 && body?.required?.how)
                    || 'This is a high-risk action; present a valid, sufficiently-assured, unused human/quorum receipt.'}`,
            }],
        _emilia: {
            gate: 'refused',
            status,
            reason,
            ...(detail ? { detail } : {}),
            challenge: body,
        },
    });
    return async function gatedTool(args = {}, extra) {
        const selector = { protocol, tool, ...(action ? { action_type: action } : {}) };
        // Without observedAction the arguments are the action. Gate compares a copy that nobody can
        // change meanwhile. A receipt is proof, and no fact of the action.
        const argumentsDecide = !('observedAction' in o);
        const facts = argumentsDecide ? without(args, RECEIPT_CARRIERS) : undefined;
        const compared = argumentsDecide ? comparable(facts) : undefined;
        let proof;
        let observedAction;
        try {
            // Both may be looked up. A promise is neither a receipt nor an action, so wait for each.
            proof = await readReceipt(args, o);
            observedAction = argumentsDecide ? compared
                : await (typeof o.observedAction === 'function' ? o.observedAction(args, extra) : o.observedAction);
        }
        catch {
            // Gate never sees this call, so it is recorded here. The agent may have chosen what was looked
            // up. The refusal stands without its record.
            for (let tries = 0; tries < 2; tries += 1) {
                try {
                    await gate.evidence?.record?.({
                        kind: 'decision', at: new Date().toISOString(), action: action ?? null, allow: false,
                        status: 428, reason: 'receipt_boundary_failed', selector, receipt_id: null, subject: null,
                    });
                    break;
                }
                catch { /* once more, as Gate does */ }
            }
            return refused('receipt_boundary_failed');
        }
        const out = await gate.run({
            selector,
            receipt: proof.receipt,
            observedAction,
            // The agent wrote these arguments and the handler acts on all of them. A manifest's list
            // says which facts must be there. It does not vouch for one that the agent added.
            requireSignedFields: argumentsDecide || Boolean(o.requireSignedFields),
        }, (authorization) => {
            if (!argumentsDecide)
                return handler(args, extra, observedAction);
            // No receipt was needed, so nothing was compared, and the tool gets what the caller sent.
            if (authorization.reason === 'not_guarded')
                return handler(args, extra, facts);
            // The tool may write to what it gets, so it gets copies. Beside what was compared it finds
            // the receipt that was read, and nothing else.
            const handed = structuredClone(compared);
            if (proof.carrier)
                handed[proof.carrier] = proof.member;
            return handler(handed, extra, structuredClone(compared));
        });
        if (!out.ok) {
            return refused(out.authorization.reason, out.body, out.status, out.authorization.detail);
        }
        const result = out.result;
        // Attach the proof without clobbering a structured tool result.
        if (result && typeof result === 'object' && !Array.isArray(result)) {
            return { ...result, _emilia: { gate: 'allowed', execution: out.execution, reliance: out.packet } };
        }
        return { result, _emilia: { gate: 'allowed', execution: out.execution, reliance: out.packet } };
    };
}
/**
 * Convenience: wrap a map of { toolName: handler } in one call. Every tool needs
 * an entry in the gate's manifest; a harmless one says `receipt_required: false`.
 * A tool without an entry is refused unless the gate was built with
 * `unlistedActions: 'pass'`.
 */
export function gateMcpTools(gate, handlers = {}, opts = {}) {
    const wrapped = {};
    for (const [tool, handler] of Object.entries(handlers)) {
        wrapped[tool] = gateMcpTool(gate, { ...opts, tool }, handler);
    }
    return wrapped;
}
export default { gateMcpTool, gateMcpTools };
//# sourceMappingURL=mcp.js.map