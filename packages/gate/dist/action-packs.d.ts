export declare const ACTION_RISK_MANIFEST_VERSION = "EP-ACTION-RISK-MANIFEST-v0.1";
/**
 * Shape of a single action-pack entry. `business_authorization` is not part
 * of the shipped defaults below but is a legitimate dynamic extension point:
 * callers (e.g. lib/gate/reference-lab.js) attach it to a manifest entry
 * after createDefaultActionRiskManifest() returns, before enforcement.
 */
type ActionPack = {
    id: string;
    label: string;
    action_type: string;
    risk?: string;
    receipt_required: boolean;
    assurance_class?: string;
    match: {
        protocol: string;
        tool: string;
    };
    why?: string;
    execution_binding?: {
        required_fields: string[];
        caid_selector?: {
            field: string;
        };
    };
    business_authorization?: Record<string, any>;
};
/**
 * An entry a deployment adds to the packs. `match` names the calls it covers, and
 * every field it gives must match: `{ protocol: 'mcp', tool }` for a tool,
 * `{ protocol: 'http', method, path }` for a web address.
 */
type ExtraAction = Omit<ActionPack, 'label' | 'match'> & {
    label?: string;
    match: {
        protocol?: string;
        tool?: string;
        method?: string;
        path?: string;
    };
};
export declare const HIGH_RISK_ACTION_PACKS: readonly ActionPack[];
export declare const DEFAULT_PASS_THROUGH_ACTIONS: readonly ActionPack[];
export declare function createDefaultActionRiskManifest({ includePassThrough, extraActions, }?: {
    includePassThrough?: boolean;
    extraActions?: readonly ExtraAction[];
}): {
    '@version': string;
    actions: (ExtraAction | {
        match: {
            protocol: string;
            tool: string;
        };
        id: string;
        label: string;
        action_type: string;
        risk?: string;
        receipt_required: boolean;
        assurance_class?: string;
        why?: string;
        execution_binding?: {
            required_fields: string[];
            caid_selector?: {
                field: string;
            };
        };
        business_authorization?: Record<string, any>;
    })[];
};
export declare const DEFAULT_GATE_MANIFEST: Readonly<{
    '@version': string;
    actions: (ExtraAction | {
        match: {
            protocol: string;
            tool: string;
        };
        id: string;
        label: string;
        action_type: string;
        risk?: string;
        receipt_required: boolean;
        assurance_class?: string;
        why?: string;
        execution_binding?: {
            required_fields: string[];
            caid_selector?: {
                field: string;
            };
        };
        business_authorization?: Record<string, any>;
    })[];
}>;
export declare function highRiskActionTypes(actions?: readonly ActionPack[]): string[];
declare const _default: {
    ACTION_RISK_MANIFEST_VERSION: string;
    HIGH_RISK_ACTION_PACKS: readonly ActionPack[];
    DEFAULT_PASS_THROUGH_ACTIONS: readonly ActionPack[];
    DEFAULT_GATE_MANIFEST: Readonly<{
        '@version': string;
        actions: (ExtraAction | {
            match: {
                protocol: string;
                tool: string;
            };
            id: string;
            label: string;
            action_type: string;
            risk?: string;
            receipt_required: boolean;
            assurance_class?: string;
            why?: string;
            execution_binding?: {
                required_fields: string[];
                caid_selector?: {
                    field: string;
                };
            };
            business_authorization?: Record<string, any>;
        })[];
    }>;
    createDefaultActionRiskManifest: typeof createDefaultActionRiskManifest;
    highRiskActionTypes: typeof highRiskActionTypes;
};
export default _default;
//# sourceMappingURL=action-packs.d.ts.map