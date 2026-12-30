// SPDX-License-Identifier: Apache-2.0
/**
 * Which provisioned directory user an SSO login belongs to. Both login paths
 * (OIDC callback and SAML ACS) ask here.
 *
 * An identity provider says several things about an account, and only some of
 * them say whose account it is. The subject (OIDC `sub`, SAML `NameID`) is the
 * provider's own name for the account. It is compared with the id the provider
 * gave the user when it provisioned the directory (SCIM `externalId`) and with
 * the `userName`. An e-mail address is an attribute that people can often change
 * themselves, so it counts only where the provider states that it verified the
 * address (OIDC `email_verified`). SAML has no such statement, so an e-mail
 * attribute in a SAML assertion never counts.
 */

import { normalizeUserName } from '@/lib/scim/core';
import { getGuardedClient } from '@/lib/write-guard';
import { logger } from '@/lib/logger.js';

export interface DirectoryVerdict {
  matched: boolean;
  active: boolean;
  user_id?: string;
}

/**
 * Everything the provider vouches for must lead to one and the same user. A
 * login that leads to nobody, or to two different people, is not matched.
 *
 * @param identity.subject the provider's own name for the account
 * @param identity.verifiedEmail an address the provider states it verified
 * @returns the verdict for the session, and the matched user's `userName`
 */
export async function resolveDirectoryUser(
  tenant: string,
  { subject, verifiedEmail }: { subject?: string; verifiedEmail?: string },
): Promise<{ directory: DirectoryVerdict; userName?: string }> {
  const lookups: Array<[column: 'external_id' | 'user_name', value: string]> = [];
  if (subject) lookups.push(['external_id', subject], ['user_name', normalizeUserName(subject)]);
  if (verifiedEmail) lookups.push(['user_name', normalizeUserName(verifiedEmail)]);
  const users = new Map<string, { id: string; active: boolean; user_name: string }>();
  try {
    const supabase = getGuardedClient();
    for (const [column, value] of lookups) {
      const { data, error } = await supabase
        .from('scim_users')
        .select('id, active, user_name')
        .eq('tenant_id', tenant)
        .eq(column, value)
        .maybeSingle();
      // Two users with the same externalId arrive here as an error as well.
      if (error) throw error;
      if (data) users.set(data.id, data);
    }
  } catch (err) {
    logger.warn('[sso/directory] lookup failed; login not matched:', (err as Error)?.message);
    return { directory: { matched: false, active: false } };
  }
  const [user] = users.values();
  if (!user || users.size > 1) return { directory: { matched: false, active: false } };
  return {
    directory: { matched: true, active: user.active !== false, user_id: user.id },
    userName: user.user_name,
  };
}
