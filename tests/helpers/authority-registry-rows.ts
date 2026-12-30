// SPDX-License-Identifier: Apache-2.0
// The rows of an authority registry, for tests that stand in for the database.
//
// Nothing here is used outside tests.

/**
 * A registry in which `subject` may start every guarded action of `organization`,
 * by table. `over` changes the grant: revoked_at, valid_to, action_scopes, ...
 */
export function registryWithGrant(organization: string, subject: string, over: Record<string, unknown> = {}) {
  return {
    authorities: [{
      authority_id: `authority:${subject}`,
      organization_id: organization,
      subject_type: 'system',
      subject_ref: subject,
      role: 'initiator',
      assurance_class: 'C',
      status: 'active',
      valid_from: '2026-01-01T00:00:00.000Z',
      valid_to: null,
      revoked_at: null,
      action_scopes: null,
      max_amount_usd: null,
      currency: 'USD',
      delegation_parent: null,
      policy_hash: null,
      ...over,
    }],
    authority_registry_epoch: [{ organization_id: organization, epoch: 1 }],
  } as Record<string, any[]>;
}
