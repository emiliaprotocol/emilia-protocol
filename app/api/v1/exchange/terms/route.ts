// SPDX-License-Identifier: Apache-2.0
// What a company accepts from other companies' agents. Anyone can read it, so an
// agent can find out what to bring before it comes.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { countingRule, EXCHANGE_ACTIONS, INSTRUCTION_TYPE, isFields, isPersonRule, termsHash } from '@/lib/exchange/instruction';
import { agentAction, exchangeAddress, lostDomain, ownDomain, publishedTerms } from '@/lib/exchange/service';
import { normalizeDomain } from '@/lib/standing/domain';
import { answer, call, companyPost, json, Refusal } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    const action = agentAction(body.action);
    if (!isFields(body.fields) || !isPersonRule(body.person)) throw new Refusal('invalid_request');
    const own = await ownDomain(company);
    if (!own.proved) return lostDomain(own.domain);
    await call('set_exchange_terms', { p_organization_id: company, p_action_type: action, p_fields: body.fields, p_person_rule: { person: body.person } });
    return json({ action, fields: body.fields, person: countingRule(action, body.person) }, 201);
  });
}

export async function GET(request: NextRequest): Promise<Response> {
  const domain = normalizeDomain(new URL(request.url).searchParams.get('company'));
  if (!domain) return epProblem(400, 'invalid_domain', 'Add ?company= and the web domain of the company, for example acme.com.');
  return answer(async () => ({
    company: domain,
    accepts: (await publishedTerms(domain)).map((t) => ({ action: t.action_type, means: EXCHANGE_ACTIONS[t.action_type], fields: t.fields, person: countingRule(t.action_type, t.person_rule), terms: termsHash(t.fields) })),
    how: {
      sign: 'A JWT signed with the key your company registered for you. Send it with your request to this company.',
      header: { typ: INSTRUCTION_TYPE, alg: 'EdDSA or ES256', kid: 'your agent id' },
      claims: { iss: 'your company domain', aud: domain, iat: 'now', exp: 'at most 7 days later', jti: 'random', action: 'one of the above', job: "your company's own number for this work, such as the purchase order", details: 'exactly the fields above', terms: 'copied from above, so that nobody can rename a field later', total: 'the most this can cost your company, as { amount, currency }. Without it, or with 0 for an order or a quote, a person has to approve wherever there is a limit' },
      if_a_person_must_approve: `${exchangeAddress()}/approvals`,
    },
  }));
}
