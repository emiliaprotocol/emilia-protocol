// SPDX-License-Identifier: Apache-2.0
// Finish a directory connection. It is saved only after the company's DNS has
// named this directory, and the directory has really answered a question about
// one person at the company's domain.
export const runtime = 'nodejs';

import type { NextRequest } from 'next/server';
import { epProblem } from '@/lib/errors';
import { normalizeClientId } from '@/lib/standing/directory';
import { call, companyAccount, companyPost, json, limitSetup, loadDirectory, namedInDns, personInDirectory, Refusal, uuid } from '@/lib/standing/service';

export async function POST(request: NextRequest): Promise<Response> {
  return companyPost(request, 'company.manage', async (company, body) => {
    const directory = await loadDirectory(company, uuid(body.directory_id));
    if (directory.connected_at) throw new Refusal('directory_not_waiting');
    const clientId = normalizeClientId(directory.provider, body.client_id);
    if (!clientId) return epProblem(400, 'invalid_client_id', 'Enter the client ID (application ID) of the app you created.');
    const account = await companyAccount(company);
    const { domain } = account;
    const email = typeof body.test_email === 'string' ? body.test_email.trim().toLowerCase() : '';
    if (!/^[^@\s/]+@[^@\s/]+$/.test(email)) return epProblem(400, 'invalid_email', 'Enter your own work sign-in address to test with.');
    if (!await namedInDns(account, directory)) {
      return epProblem(409, 'record_not_found', 'We cannot see both DNS records yet: the one that proves your domain and the one for this directory. New records can take a while to appear. Try again in a few minutes.');
    }

    await limitSetup(company);
    const person = await personInDirectory({ ...directory, client_id: clientId }, email);
    if (!person) return epProblem(409, 'person_not_found', 'The connection works, but that person is not in the directory. Try the address they sign in with.');
    if (!person.login.endsWith(`@${domain}`)) throw new Refusal('person_outside_domain');
    await call('connect_company_directory', { p_organization_id: company, p_directory_id: directory.directory_id, p_client_id: clientId });
    return json({ connected: true, tested_with: { name: person.name, email: person.login, enabled: person.enabled } });
  });
}
