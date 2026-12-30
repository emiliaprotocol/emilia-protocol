// @ts-nocheck
// SPDX-License-Identifier: Apache-2.0
// The canonical form of the values that EMILIA Gate compares and hashes. The comparison
// of what the executor observed with what was signed is in observed-action.ts.
import crypto from 'node:crypto';
export const EXECUTION_BINDING_VERSION = 'EP-GATE-EXECUTION-BINDING-v1';
const MAX_JSON_DEPTH = 64;
const MAX_JSON_NODES = 50000;
const MAX_JSON_STRING_BYTES = 1024 * 1024;
function validUnicodeString(value) {
    for (let i = 0; i < value.length; i++) {
        const unit = value.charCodeAt(i);
        if (unit >= 0xd800 && unit <= 0xdbff) {
            const next = value.charCodeAt(++i);
            if (!(next >= 0xdc00 && next <= 0xdfff))
                return false;
        }
        else if (unit >= 0xdc00 && unit <= 0xdfff)
            return false;
    }
    return true;
}
export function isPlainObject(value) {
    if (value === null || typeof value !== 'object' || Array.isArray(value))
        return false;
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
}
/**
 * Match the hardened EP canonical JSON safety profile: valid Unicode strings,
 * booleans, null, safe integers, dense arrays, and plain data objects. Object
 * identity is unique across the graph, so cycles and aliases both refuse.
 */
export function assertCanonicalJson(value) {
    const stack = [{ value, depth: 0 }];
    const seen = new WeakSet();
    let nodes = 0;
    let stringBytes = 0;
    while (stack.length) {
        // stack.length > 0 here guarantees pop() returns an element, but
        // Array#pop()'s type is always T | undefined.
        const current = stack.pop();
        if (++nodes > MAX_JSON_NODES || current.depth > MAX_JSON_DEPTH) {
            throw new TypeError('value exceeds the EP canonical JSON resource profile');
        }
        const v = current.value;
        if (v === null || typeof v === 'boolean')
            continue;
        if (typeof v === 'string') {
            if (!validUnicodeString(v))
                throw new TypeError('value contains invalid Unicode');
            stringBytes += Buffer.byteLength(v, 'utf8');
            if (stringBytes > MAX_JSON_STRING_BYTES)
                throw new TypeError('value exceeds the EP canonical JSON string limit');
            continue;
        }
        if (typeof v === 'number') {
            if (!Number.isSafeInteger(v))
                throw new TypeError('value contains a non-safe integer');
            continue;
        }
        if (!Array.isArray(v) && !isPlainObject(v)) {
            throw new TypeError('value contains a non-plain JSON object');
        }
        if (seen.has(v))
            throw new TypeError('value contains a cycle or alias');
        seen.add(v);
        if (Array.isArray(v)) {
            const ownKeys = Reflect.ownKeys(v);
            if (ownKeys.length !== v.length + 1 || !ownKeys.includes('length')) {
                throw new TypeError('value contains a sparse or extended array');
            }
            for (let i = 0; i < v.length; i++) {
                const descriptor = Object.getOwnPropertyDescriptor(v, String(i));
                if (!descriptor || descriptor.enumerable !== true || !Object.hasOwn(descriptor, 'value')) {
                    throw new TypeError('value contains a sparse or accessor array');
                }
                stack.push({ value: descriptor.value, depth: current.depth + 1 });
            }
            continue;
        }
        for (const key of Reflect.ownKeys(v)) {
            if (typeof key !== 'string' || !validUnicodeString(key)) {
                throw new TypeError('value contains a non-JSON object key');
            }
            const descriptor = Object.getOwnPropertyDescriptor(v, key);
            if (!descriptor || descriptor.enumerable !== true || !Object.hasOwn(descriptor, 'value')) {
                throw new TypeError('value contains a non-data JSON property');
            }
            stringBytes += Buffer.byteLength(key, 'utf8');
            if (stringBytes > MAX_JSON_STRING_BYTES)
                throw new TypeError('value exceeds the EP canonical JSON string limit');
            stack.push({ value: descriptor.value, depth: current.depth + 1 });
        }
    }
}
function canonicalizeValidated(v) {
    if (v === null)
        return 'null';
    if (Array.isArray(v))
        return `[${v.map(canonicalizeValidated).join(',')}]`;
    if (typeof v === 'object') {
        return `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonicalizeValidated(v[k])).join(',')}}`;
    }
    return JSON.stringify(v);
}
export function canonicalize(v) {
    assertCanonicalJson(v);
    return canonicalizeValidated(v);
}
export function hashCanonical(v) {
    return crypto.createHash('sha256').update(canonicalize(v)).digest('hex');
}
export default { EXECUTION_BINDING_VERSION, canonicalize, hashCanonical };
//# sourceMappingURL=execution-binding.js.map