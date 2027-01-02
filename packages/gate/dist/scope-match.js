// @ts-nocheck
// SPDX-License-Identifier: Apache-2.0
/**
 * Actions that `executeWithCapability` has matched to the scope a capability's issuer
 * signed. Gate compares an observed action with the receipt that comes with it. The base
 * receipt of a capability says what the budget is for and cannot name each single spend:
 * the signed scope does. The mark belongs to one object that was made for one spend, so
 * neither a request nor a `capability` that somebody merely presents can carry it. A function that
 * was handed the marked object must not show it to another `check()`.
 *
 * Internal: not part of the package's public surface.
 */
const matched = new WeakMap();
export function markScopeMatched(action, profile) {
    matched.set(action, profile);
}
/** The profile of the scope that matched this action, or undefined when none did. */
export function matchedScopeProfile(action) {
    return action !== null && typeof action === 'object' ? matched.get(action) : undefined;
}
//# sourceMappingURL=scope-match.js.map