export declare const EXECUTION_BINDING_VERSION = "EP-GATE-EXECUTION-BINDING-v1";
export declare function isPlainObject(value: any): boolean;
/**
 * Match the hardened EP canonical JSON safety profile: valid Unicode strings,
 * booleans, null, safe integers, dense arrays, and plain data objects. Object
 * identity is unique across the graph, so cycles and aliases both refuse.
 */
export declare function assertCanonicalJson(value: any): void;
export declare function canonicalize(v: any): any;
export declare function hashCanonical(v: any): string;
declare const _default: {
    EXECUTION_BINDING_VERSION: string;
    canonicalize: typeof canonicalize;
    hashCanonical: typeof hashCanonical;
};
export default _default;
//# sourceMappingURL=execution-binding.d.ts.map