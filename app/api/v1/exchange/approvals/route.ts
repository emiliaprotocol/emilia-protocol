// SPDX-License-Identifier: Apache-2.0
// An agent asks its own person to approve one exact instruction. The signature
// on the instruction is what lets it ask. Asking again tells it the answer.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { getPublicBaseUrl } from '@/lib/env';
import { readEpJson } from '@/lib/http/route-body';
import { checkRateLimit } from '@/lib/rate-limit';
import { answerOn, random } from '@/lib/exchange/passkeys';
import { misfitting, publishedTerms, signedInstruction } from '@/lib/exchange/service';
import { normalizeDomain } from '@/lib/standing/domain';
import { answer, call, json, read, Refusal } from '@/lib/standing/service';
import { getGuardedClient } from '@/lib/write-guard';

export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 32 * 1024);
  if (!parsed.ok) return parsed.response;
  return answer(async () => {
    const from = normalizeDomain(parsed.value?.from);
    if (!from) throw new Refusal('invalid_request');
    const signed = await signedInstruction(parsed.value.instruction, from);
    if (signed instanceof Response) return signed;
    const { agent, instruction } = signed;
    const said = (asked: { approval_id: string; decision: string | null; expires_at: string }) =>
      json({ state: asked.decision ?? 'waiting', page: `${getPublicBaseUrl()}/company/approve#${asked.approval_id}`, expires_at: asked.expires_at });
    // Checking for the answer is free, so somebody who repeats an instruction cannot use up what the agent needs.
    const before = await read(getGuardedClient().from('exchange_approvals').select('approval_id, decision, expires_at').eq('instruction_hash', instruction.hash).maybeSingle());
    // An answered question cannot be asked again, so only a new instruction helps.
    if (before?.decision === 'yes' && !(await answerOn(instruction.hash))!.counts) throw new Refusal('approval_ended');
    if (before) return said(before);
    if (!(await checkRateLimit(`${agent.authority_id}>${instruction.to}`, 'exchange_approval')).allowed) throw new Refusal('too_many_requests');
    const terms = (await publishedTerms(instruction.to)).find((t) => t.action_type === instruction.action);
    const wrong = misfitting(terms, instruction);
    if (wrong) return wrong;
    // Counted last: only an instruction that is new, and that fits, gets this far.
    if (!(await checkRateLimit(agent.authority_id, 'exchange_question')).allowed) throw new Refusal('too_many_requests');
    return said(await call('ask_exchange_approval', {
      p_organization_id: agent.organization_id, p_authority_id: agent.authority_id, p_instruction_hash: instruction.hash, p_instruction: parsed.value.instruction, p_fields: terms!.fields,
      p_expires_at: new Date(instruction.expiresAt * 1000).toISOString(), p_yes_challenge: random(), p_no_challenge: random(),
    }));
  });
}
