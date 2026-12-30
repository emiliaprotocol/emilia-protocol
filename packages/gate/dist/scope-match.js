// @ts-nocheck
// SPDX-License-Identifier: Apache-2.0
/**
 * Actions that `executeWithCapability` has matched to the scope a capability's issuer
 * signed. Gate compares an observed action with the receipt that comes with it. The base
 * receipt of a capability says what the budget is for and cannot name each single spend:
 * the signed scope does. The mark belongs to one object that was made for one spend, so
 * neither a request nor a `capability` that somebody merely presents can carry it.
 *
 * Internal: not part of the package's public surface.
 */
const matched = new WeakSet();
export function markScopeMatched(action) {
    matched.add(action);
}
export function isScopeMatched(action) {
    return action !== null && typeof action === 'object' && matched.has(action);
}
//# sourceMappingURL=scope-match.js.map