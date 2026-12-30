// SPDX-License-Identifier: Apache-2.0
// Everything a company has set up and done here, for its own page.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { ALWAYS_A_PERSON, countingRule, EXCHANGE_ACTIONS } from '@/lib/exchange/instruction';
import { exchangeAddress, ownDomain } from '@/lib/exchange/service';
import { companySays, ORDER_RULES, orderRuleRecord } from '@/lib/standing/domain';
import { answer, call, companyAccount, companyFor, json, read, standingSigner } from '@/lib/standing/service';
import { getGuardedClient } from '@/lib/write-guard';

const JOB = 'clearing_id, sender_domain, receiver_domain, agent, person_name, action_type, job, details, approved_at, cleared_at, state, reference, reported_at, released_at, accepted_by, company_key';

export async function GET(request: NextRequest): Promise<Response> {
  const who = await companyFor(request, 'company.manage');
  if ('response' in who) return who.response;
  return answer(async () => {
    const db = getGuardedClient();
    const mine = (table: string, columns: string, by = 'organization_id') => read<any[]>(db.from(table).select(columns).eq(by, who.company));
    const latest = (by: string) => read<any[]>(db.from('exchange_jobs').select(JOB).eq(by, who.company).order('cleared_at', { ascending: false }).range(0, 99));
    const { domain } = await companyAccount(who.company);
    // Accepted with a key from the domain, so shown to whoever has the domain now.
    const signedHere = async () => (!(await ownDomain(who.company)).proved ? []
      : read<any[]>(db.from('exchange_jobs').select(JOB).eq('sender_domain', domain).is('organization_id', null).order('cleared_at', { ascending: false }).range(0, 99)));
    const [terms, agents, passkeys, approvals, orders, now, sent, received, signed, signer] = await Promise.all([
      mine('exchange_terms', 'action_type, fields, person_rule, updated_at'),
      mine('exchange_agents', 'authority_id, person_rule, created_at'),
      mine('company_passkeys', 'subject_ref, created_at, ended_at'),
      mine('exchange_approvals', 'approval_id, authority_id, subject_ref, created_at, expires_at, decision, decided_at'),
      call('open_exchange_orders', { p_organization_id: who.company }),
      // The page works without this answer; it then says that there is no rule yet.
      companySays(domain).then(({ rule }) => rule, () => null),
      latest('organization_id'), latest('receiver_id'), signedHere().catch(() => null), standingSigner(),
    ]);
    return json({ exchange: exchangeAddress(), key: signer?.publicJwk ?? null, actions: EXCHANGE_ACTIONS, always_a_person: ALWAYS_A_PERSON,
      terms: terms.map((t) => ({ ...t, person_rule: countingRule(t.action_type, t.person_rule) })), agents, passkeys: passkeys.filter((p) => !p.ended_at), approvals, orders,
      order_rules: { now, records: Object.fromEntries(ORDER_RULES.map((rule) => [rule, orderRuleRecord(domain, rule)])) }, sent, received, signed });
  });
}
