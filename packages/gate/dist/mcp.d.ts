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
type Obj = Record<string, any>;
type GateMcpToolOptions = {
    tool?: string;
    protocol?: string;
    action?: string;
    observedAction?: Obj | ((args: Obj, extra: any) => any);
    receipt?: Obj | ((args: Obj) => any);
};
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
export declare function gateMcpTool(gate: any, o: GateMcpToolOptions | undefined, handler: any): (args: {} | undefined, extra: any) => Promise<any>;
/**
 * Convenience: wrap a map of { toolName: handler } in one call. Every tool needs
 * an entry in the gate's manifest; a harmless one says `receipt_required: false`.
 * A tool without an entry is refused unless the gate was built with
 * `unlistedActions: 'pass'`.
 */
export declare function gateMcpTools(gate: any, handlers?: {}, opts?: {}): {};
declare const _default: {
    gateMcpTool: typeof gateMcpTool;
    gateMcpTools: typeof gateMcpTools;
};
export default _default;
//# sourceMappingURL=mcp.d.ts.map