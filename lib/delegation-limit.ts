// SPDX-License-Identifier: Apache-2.0

/**
 * Why the value limit of a delegation does not cover a request, or null when it
 * does. A limit that cannot be read covers nothing, and neither does a request
 * that states no value: leaving the value out must not lift the limit.
 */
export function delegationLimitRefusal(delegation: { max_value_usd?: unknown }, valueUsd: unknown): string | null {
  const stored = delegation.max_value_usd;
  if (stored === null || stored === undefined) return null;
  const limit = typeof stored === 'number' ? stored
    : typeof stored === 'string' && /^\d+(\.\d+)?$/.test(stored) ? Number(stored)
    : Number.NaN;
  if (!Number.isFinite(limit) || limit < 0) return 'The value limit of the delegation cannot be read';
  if (typeof valueUsd !== 'number' || !Number.isFinite(valueUsd) || valueUsd < 0) {
    return `The delegation is limited to ${limit} USD, and the request states no value`;
  }
  return valueUsd > limit ? `The value of ${valueUsd} USD exceeds the delegation limit of ${limit} USD` : null;
}
