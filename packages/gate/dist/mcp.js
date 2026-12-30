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
 *   server.tool('release_payment', schema,
 *     gateMcpTool(gate, { tool: 'release_payment' }, async (args) => actuallyPay(args)));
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
 * are compared, and those are what the agent says.
 *
 * The tool gets what was compared as its third argument, after `args` and `extra`.
 * Act on that object. A tool that looks the action up once more can find another
 * one, which nobody approved.
 */
import { parseReceiptCarrier } from '@emilia-protocol/require-receipt';
/** The members of the arguments that carry a receipt. They are proof, not facts of the action. */
const RECEIPT_CARRIERS = ['_emilia_receipt', 'emilia_receipt', '_emilia_receipt_b64'];
function argumentsAsFacts(args) {
    if (!args || typeof args !== 'object' || !RECEIPT_CARRIERS.some((name) => Object.hasOwn(args, name)))
        return args;
    const members = Object.getOwnPropertyDescriptors(args);
    for (const name of RECEIPT_CARRIERS)
        delete members[name];
    return Object.create(Object.getPrototypeOf(args), members);
}
function resolveReceipt(args, opts) {
    if (typeof opts.receipt === 'function')
        return opts.receipt(args);
    if (opts.receipt)
        return opts.receipt;
    if (args && typeof args === 'object') {
        if (args._emilia_receipt)
            return args._emilia_receipt;
        if (args.emilia_receipt)
            return args.emilia_receipt;
        if (typeof args._emilia_receipt_b64 === 'string') {
            return parseReceiptCarrier(args._emilia_receipt_b64);
        }
    }
    return null;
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
 *   compared. An option that is there but empty is refused, like a lookup that finds nothing
 * @param {object|function} [o.receipt] override receipt resolution. The args are then compared
 *   with everything in them, so give `observedAction` as well when the receipt travels in an
 *   argument of your own name
 * @param {function} handler the real tool implementation (args, extra, observedAction) => result;
 *   the third argument is the object that was compared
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
        let receipt;
        let observedAction;
        try {
            // Both may be looked up. A promise is neither a receipt nor an action, so wait for each.
            receipt = await resolveReceipt(args, o);
            observedAction = await (typeof o.observedAction === 'function'
                ? o.observedAction(args, extra)
                : ('observedAction' in o ? o.observedAction : argumentsAsFacts(args)));
        }
        catch {
            return refused('receipt_boundary_failed');
        }
        const out = await gate.run({ selector, receipt, observedAction }, () => handler(args, extra, observedAction));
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