// SPDX-License-Identifier: Apache-2.0
// Name a person who can act for the company, after finding them enabled in its
// own directory right now.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { EXCHANGE_ACTIONS } from '@/lib/exchange/instruction';
import { call, companyPost, json, limitSetup, loadDirectory, personInDirectory, Refusal, STANDING_ACTIONS, uuid } from '@/lib/standing/service';

const YEAR_MS = 365 * 24 * 60 * 60 * 1000;

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    if (typeof body.action !== 'string' || ![STANDING_ACTIONS, EXCHANGE_ACTIONS].some((known) => Object.hasOwn(known, body.action))) throw new Refusal('invalid_request');
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!/^[^@\s/]+@[^@\s/]+$/.test(email)) return epProblem(400, 'invalid_email', "Enter the person's work sign-in address.");
    const directory = await loadDirectory(company, uuid(body.directory_id));
    if (!directory.connected_at) throw new Refusal('directory_not_connected');
    await limitSetup(company);
    const person = await personInDirectory(directory, email);
    if (!person || person.login !== email) return epProblem(409, 'person_not_found', 'Your directory has nobody with exactly that sign-in address.');
    if (!person.enabled) return epProblem(409, 'person_shut_off', "This person's account is shut off in your directory.");
    const authorityId = await call<string>('grant_company_authority', {
      p_organization_id: company, p_directory_id: directory.directory_id, p_directory_user_id: person.id, p_subject_ref: email,
      p_display_name: person.name || email, p_action_type: body.action, p_valid_to: new Date(Date.now() + YEAR_MS).toISOString(),
    });
    return json({ authority_id: authorityId, person: { name: person.name || email, email }, action: body.action }, 201);
  });
}
