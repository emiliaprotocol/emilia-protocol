/**
 * @emilia-protocol/verify/web — Zero-Dependency Trust Verification (Web Crypto)
 *
 * The browser/edge/Deno counterpart to index.js. Identical verification
 * semantics, but built on the W3C Web Crypto API (globalThis.crypto.subtle)
 * instead of Node's `crypto` module — so a receipt can be verified entirely
 * inside the relying party's own browser tab, with nothing uploaded and no
 * server trusted. Same input, same `{ valid, checks }` output as index.js
 * (proven byte-for-byte in web.test.js).
 *
 * Pure ESM, zero dependencies. Functions are async because Web Crypto is.
 *
 * @license Apache-2.0
 */
import { canonicalizeStrictJson } from './strict-json.js';
type JsonObject = Record<string, any>;
interface WebOptions {
    allowLegacyMerkle?: boolean;
    v2?: boolean;
    allowedOrigins?: string[];
    rpId?: string;
    allowUnsigned?: boolean;
    previousSignCount?: number;
    counterPolicy?: 'observe' | 'enforce';
    mode?: 'relying-party' | 'offline-integrity';
}
export declare const canonicalize: typeof canonicalizeStrictJson;
export declare const MERKLE_V2_ALG = "EP-MERKLE-v2";
/**
 * Verify an EP receipt document in the browser. Mirrors index.js verifyReceipt.
 * @param {object} doc
 * @param {string} publicKeyBase64url - Ed25519 public key (SPKI DER, base64url)
 * @returns {Promise<{valid:boolean, checks:{version:boolean,signature:boolean,anchor:boolean|null}, error?:string}>}
 */
export declare function verifyReceipt(doc: JsonObject, publicKeyBase64url: string, opts?: WebOptions): Promise<{
    valid: boolean;
    checks: {
        version: boolean;
        signature: boolean;
        anchor: boolean | null;
    };
    error: string;
} | {
    valid: boolean;
    checks: {
        version: boolean;
        signature: boolean;
        anchor: boolean | null;
    };
    error?: undefined;
}>;
/** @returns {Promise<boolean>} */
export declare function verifyMerkleAnchor(leafHash: unknown, proof: unknown, expectedRoot: unknown, opts?: WebOptions): Promise<boolean>;
/**
 * Verify a Class A (approver-held key) signoff fully offline, in the browser.
 * Mirrors index.js verifyWebAuthnSignoff.
 *
 * `opts.mode` selects the verification posture:
 *   - 'relying-party': an authoritative relying-party check. `rpId` AND
 *     `allowedOrigins` are REQUIRED; omitting either fails the verdict with
 *     'rp_pins_required' and `checks.rp_id_hash === false`. This makes it
 *     impossible for a caller that intends an authoritative check to silently
 *     skip origin/rp scoping by forgetting the pins.
 *   - 'offline-integrity' (default): today's portable integrity check —
 *     challenge/action/nonce binding, ceremony type, UP/UV flags, and the
 *     device signature are verified; origin is asserted only when the caller
 *     supplies pins, and `checks.rp_id_hash` stays null when unpinned. This is
 *     the documented posture for the public /verify page and demos, which have
 *     no out-of-band relying-party trust profile.
 * @returns {Promise<{valid:boolean, checks:object, error?:string}>}
 */
export declare function verifyWebAuthnSignoff(signoff: JsonObject, approverPublicKeySpkiB64u: string, opts?: WebOptions): Promise<{
    valid: boolean;
    checks: {
        challenge_binding: boolean;
        client_data_type: boolean;
        user_present: boolean;
        user_verified: boolean;
        rp_id_hash: boolean | null;
        signature: boolean;
    };
    authenticator: {
        sign_count: number;
        backup_eligible: boolean;
        backup_state: boolean;
        counter_status: string;
    } | null;
    error: string;
} | {
    valid: boolean;
    checks: {
        challenge_binding: boolean;
        client_data_type: boolean;
        user_present: boolean;
        user_verified: boolean;
        rp_id_hash: boolean | null;
        signature: boolean;
    };
    authenticator: {
        sign_count: number;
        backup_eligible: boolean;
        backup_state: boolean;
        counter_status: string;
    };
    error?: undefined;
}>;
/**
 * Verify an EP commitment proof (EP-PROOF-v1) in the browser. Mirrors index.js:
 * the signature covers the whole document without its `signature` member, and
 * the claim and the end date are read only after it verified.
 * @returns {Promise<{valid:boolean, claim:object|null, signed?:boolean, expires_at?:string|null, error?:string}>}
 */
export declare function verifyCommitmentProof(proof: JsonObject, publicKeyBase64url: string, options?: WebOptions): Promise<JsonObject>;
/** @returns {Promise<{valid:boolean, total:number, verified:number, failed:string[]}>} */
export declare function verifyReceiptBundle(bundle: JsonObject, publicKeyBase64url: string): Promise<{
    valid: boolean;
    total: number;
    verified: number;
    failed: string[];
}>;
/** True if Web Crypto with the algorithms EP needs is available in this runtime. */
export declare function isSupported(): boolean;
export {};
//# sourceMappingURL=web.d.ts.map