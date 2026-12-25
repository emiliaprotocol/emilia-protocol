// SPDX-License-Identifier: Apache-2.0
// Register an agent that acts for a person at your company, with the public half
// of its own key. End it like any other permission, at /standing/people/end.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { agentPublicKey, isPersonRule } from '@/lib/exchange/instruction';
import { call, companyPost, json, Refusal, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    if (typeof body.agent !== 'string' || !isPersonRule(body.person)) throw new Refusal('invalid_request');
    const key = await agentPublicKey(body.public_key);
    if (!key) return epProblem(400, 'invalid_key', 'Give the public half of an Ed25519 or P-256 key as a JWK. Never send the private half.');
    const id = await call<string>('add_exchange_agent', {
      p_organization_id: company, p_person_authority_id: uuid(body.person_authority_id), p_agent: body.agent.trim(), p_public_jwk: key, p_person_rule: { person: body.person },
    });
    return json({ agent_id: id, agent: body.agent.trim() }, 201);
  });
}
