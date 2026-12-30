// SPDX-License-Identifier: Apache-2.0
/**
 * A presented value as text for a message.
 *
 * `${value}` and String(value) call the value's own toString. A presenter who
 * sends {"toString": 1} would make a verifier throw where it has to refuse. Text,
 * numbers, true, false and null stay as they are; an object or a list is named by
 * its kind.
 */
export function shown(value) {
    if (Array.isArray(value))
        return 'a list';
    return value !== null && typeof value === 'object' ? 'an object' : String(value);
}
//# sourceMappingURL=presented-text.js.map