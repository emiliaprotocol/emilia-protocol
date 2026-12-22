// SPDX-License-Identifier: Apache-2.0
// An agent asks its own person to approve one exact instruction. The signature
// on the instruction is what lets it ask. Asking again tells it the answer.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { getPublicBaseUrl } from '@/lib/env';
import { readEpJson } from '@/lib/http/route-body';
import { checkRateLimit } from '@/lib/rate-limit';
import { misfit } from '@/lib/exchange/instruction';
import { random } from '@/lib/exchange/passkeys';
import { publishedTerms, signedInstruction } from '@/lib/exchange/service';
import { normalizeDomain } from '@/lib/standing/domain';
import { answer, call, json, Refusal } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 32 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => {
    const from = normalizeDomain(parsed.value?.from);
    if (!from) throw new Refusal('invalid_request');
    const signed = await signedInstruction(parsed.value.instruction, from);
    if (signed instanceof Response) return signed;
    const { agent, instruction } = signed;
    if (!(await checkRateLimit(agent.organization_id, 'exchange_approval')).allowed) throw new Refusal('too_many_requests');
    const terms = (await publishedTerms(instruction.to)).find((t) => t.action_type === instruction.action);
    if (!terms) throw new Refusal('no_terms');
    const field = misfit(terms.fields, instruction.details);
    if (field !== null) return epProblem(409, 'details_do_not_fit', `The details do not match the terms at "${field}".`, { field });
    const asked = await call('ask_exchange_approval', {
      p_organization_id: agent.organization_id, p_authority_id: agent.authority_id, p_instruction_hash: instruction.hash, p_instruction: parsed.value.instruction,
      p_expires_at: new Date(instruction.expiresAt * 1000).toISOString(), p_yes_challenge: random(), p_no_challenge: random(),
    });
    return json({ state: asked.decision ?? 'waiting', page: `${getPublicBaseUrl()}/company/approve#${asked.approval_id}`, expires_at: asked.expires_at });
  });
}
