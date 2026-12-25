// SPDX-License-Identifier: Apache-2.0
// Open a company account by proving a web domain, or read your own account.
export const runtime = 'nodejs';

import crypto from 'node:crypto';
import type { NextRequest } from 'next/server';
import { generateApiKey } from '@/lib/supabase';
import { getGuardedClient } from '@/lib/write-guard';
import { epProblem } from '@/lib/errors';
import { readEpJson } from '@/lib/http/route-body';
import { getPublicBaseUrl } from '@/lib/env';
import { directoryRecord, domainProof, domainShows, normalizeDomain } from '@/lib/standing/domain';
import { connectionAddress } from '@/lib/standing/directory';
import { answer, call, companyFor, json, read } from '@/lib/standing/service';

/**
 * Without `secret`: returns a new secret and the DNS record to publish.
 * With it: checks the record and opens the account. The key is shown once.
 */
export async function POST(request: NextRequest): Promise<Response> {
  const parsed = await readEpJson(request, 4 * 1024);
  if (!parsed.ok) return parsed.response;
  const { name: givenName, domain: given, secret } = parsed.value ?? {};
  const domain = normalizeDomain(given);
  if (!domain) return epProblem(400, 'invalid_domain', 'Enter your company web domain, for example acme.com.');
  if (secret === undefined) {
    const fresh = crypto.randomBytes(32).toString('base64url');
    const { host, value } = domainProof(domain, fresh);
    return json({ domain, secret: fresh, record: { type: 'TXT', host, value } });
  }
  if (typeof secret !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(secret)) return epProblem(400, 'invalid_request', 'Start again to get a new DNS record.');
  // Invisible and direction-changing characters can make one name look like another.
  const name = typeof givenName === 'string' ? givenName.normalize('NFKC').replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '').trim() : '';
  if (!name || name.length > 200) return epProblem(400, 'invalid_name', 'Enter your company name.');

  return answer(async () => {
    const { proofHash, value } = domainProof(domain, secret);
    if (!await domainShows(domain, value)) {
      return epProblem(409, 'record_not_found', 'We cannot see the DNS record yet. New records can take a while to appear. Try again in a few minutes.');
    }
    const organizationId = `@org:${crypto.randomUUID()}`;
    const { key, hash, prefix } = generateApiKey();
    await call('open_company_account', {
      p_organization_id: organizationId, p_name: name, p_domain: domain,
      p_proof_hash: proofHash, p_key_hash: hash, p_key_prefix: prefix,
    });
    return json({ company: { id: organizationId, name, domain }, api_key: key }, 201);
  });
}

export async function GET(request: NextRequest): Promise<Response> {
  const who = await companyFor(request, 'company.manage');
  if ('response' in who) return who.response;
  return answer(async () => {
    const { company } = who;
    const db = getGuardedClient();
    const [account, directories, people, authorities, given, held, keys] = await Promise.all([
      read(db.from('company_accounts').select('organization_id, name, domain, verified_at').eq('organization_id', company).maybeSingle()),
      read<any[]>(db.from('company_directories').select('directory_id, provider, host, client_id, connected_at').eq('organization_id', company)),
      read<any[]>(db.from('company_people').select('subject_ref, display_name, directory_id').eq('organization_id', company)),
      read<any[]>(db.from('authorities').select('authority_id, subject_type, subject_ref, status, valid_to, action_scopes, delegation_parent').eq('organization_id', company)),
      read<any[]>(db.from('company_links').select('link_id, authority_id, action_type, asker_domain, created_at, expires_at, accepted_at, ended_at').eq('organization_id', company)),
      read<any[]>(db.from('company_links').select('link_id, action_type, supplier_domain, person_name, person_email, actor, accepted_at, ended_at, ended_by').eq('audience', company)),
      call<any[]>('company_keys', { p_organization_id: company }),
    ]);
    if (!account) return epProblem(403, 'company_not_found', 'This key does not belong to a company account.');
    return json({
      company: account,
      directories: directories.map((row) => ({ ...row, address: connectionAddress(getPublicBaseUrl(), row.directory_id), record: directoryRecord(account.domain, row.provider, row.host) })),
      people, authorities, links_given: given, keys,
      // A link the supplier ended stays until this company puts it aside.
      links_held: held.filter((link) => link.ended_by !== company).map(({ ended_by: _by, ...link }) => link),
    });
  });
}
