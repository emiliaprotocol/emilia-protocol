// SPDX-License-Identifier: Apache-2.0
//
// For whom a hosted receipt is.
//
// The hosted service signs the receipts of all its customers with one operator
// key. The signature says who issued a receipt. It cannot say whose approval the
// receipt records, so every receipt that the service signs for a customer names
// that customer in the signed payload (docs/trust-receipt-spec.md, section 2.1):
//
//   audience: "ep:org:<organization id>:<environment>"
//
// A checker that trusts the operator key accepts the receipt only where exactly
// this value was set (@emilia-protocol/require-receipt, option `audience`).
//
// WHERE THE VALUE COMES FROM. From the authenticated account, never from the
// request: a caller who could choose it could issue receipts for somebody else. It
// is recorded in the append-only audit log together with the receipt, and signed
// from there. A receipt whose audience is not known is not signed at all.

import type { SupabaseClient } from '@supabase/supabase-js';
import { authEntityOrganizationId } from './auth-projections.js';
import type { GuardAuditEvent } from './guard-signoff-binding.js';

/** The environments an account can have (tenant_environments.name). */
export const RECEIPT_ENVIRONMENTS = Object.freeze(['development', 'staging', 'production'] as const);

// A tenant key belongs to one environment. An entity key carries none. It is
// always a live key (`ep_live_...`), and live means production: generateApiKey in
// lib/cloud/tenant-manager.ts names production keys `ept_live_` and all others
// `ept_test_`.
const ENTITY_KEY_ENVIRONMENT = 'production';
const CLOUD_KEY_ACTOR = /^ep:cloud-key:(.+)$/;
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f]/;
const MAX_ORGANIZATION_ID_LENGTH = 256;

/**
 * Write the audience for one organization (or tenant) and environment, or null when
 * either is not one an account can have. No environment contains a colon, so the
 * last colon always ends the organization id and no two accounts share a value.
 */
export function receiptAudience(organizationId: unknown, environment: unknown): string | null {
  if (typeof organizationId !== 'string' || organizationId.trim() === ''
      || organizationId.length > MAX_ORGANIZATION_ID_LENGTH || CONTROL_CHARACTER.test(organizationId)
      || !(RECEIPT_ENVIRONMENTS as readonly unknown[]).includes(environment)) return null;
  return `ep:org:${organizationId}:${environment}`;
}

/**
 * The audience of the receipts an authenticated account creates, or null when the
 * account belongs to no organization. It takes the account and nothing else, so no
 * value from a request can get here.
 */
export function accountReceiptAudience(auth: unknown): string | null {
  // authenticateGuardRequest() (lib/guard-auth.ts) puts a tenant key's environment here.
  const tenantKey = (auth as { guard_cloud?: { environment?: unknown } } | null | undefined)?.guard_cloud;
  return receiptAudience(authEntityOrganizationId(auth), tenantKey ? tenantKey.environment : ENTITY_KEY_ENVIRONMENT);
}

/**
 * The audience recorded with a receipt, or null. It counts only when it names the
 * organization the receipt itself belongs to: a record that contradicts itself is
 * not signed.
 */
export function recordedReceiptAudience(state: Record<string, any> | null | undefined): string | null {
  const recorded = state?.audience;
  return typeof recorded === 'string' && RECEIPT_ENVIRONMENTS.some(
    (environment) => receiptAudience(state?.organization_id, environment) === recorded,
  ) ? recorded : null;
}

/**
 * The audience of a stored receipt: the recorded one, or, for a receipt from before
 * it was recorded, the one its creator's account has. Both parts are looked up in
 * that account, never guessed and never believed from the stored receipt: an approval
 * from a test environment cannot come out as one for production, nor one account's as
 * another's.
 */
export async function loadReceiptAudience(
  supabase: SupabaseClient,
  created: GuardAuditEvent,
): Promise<string | null> {
  const state = created?.after_state;
  if (state?.audience !== undefined) return recordedReceiptAudience(state);
  const actorId = String(created?.actor_id ?? '');
  const keyId = CLOUD_KEY_ACTOR.exec(actorId)?.[1];
  const { data, error } = keyId
    ? await supabase.from('tenant_api_keys').select('tenant_id, environment').eq('key_id', keyId).maybeSingle()
    : await supabase.from('entities').select('organization_id').eq('entity_id', actorId).maybeSingle();
  if (error || !data) return null;
  const account = data as { tenant_id?: unknown; organization_id?: unknown; environment?: unknown };
  const organizationId = keyId ? account.tenant_id : account.organization_id;
  return organizationId === state?.organization_id
    ? receiptAudience(organizationId, keyId ? account.environment : ENTITY_KEY_ENVIRONMENT)
    : null;
}
