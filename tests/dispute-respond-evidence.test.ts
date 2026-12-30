// SPDX-License-Identifier: Apache-2.0
//
// `evidence` is optional in a dispute response. The write layer hashes the
// command as canonical JSON, which has no "undefined": a field that was left
// out has to reach it as null.

import { NextRequest } from 'next/server';
import { expect, it, vi } from 'vitest';
import { isCanonicalizable } from '@/lib/canonical-json';

const commands: { input: Record<string, unknown> }[] = [];

vi.mock('@/lib/supabase', async (importOriginal) => ({
  ...await importOriginal<object>(),
  authenticateRequest: async () => ({ entity: { id: '00000000-0000-4000-8000-000000000001', entity_id: 'acme-bot' } }),
}));
vi.mock('@/lib/protocol-write', async (importOriginal) => ({
  ...await importOriginal<object>(),
  protocolWrite: async (command: { input: Record<string, unknown> }) => {
    commands.push(command);
    return { dispute_id: command.input.dispute_id, status: 'under_review' };
  },
}));

it.each([
  ['without evidence', {}, null],
  ['with evidence', { evidence: { tracking: 'ZX1' } }, { tracking: 'ZX1' }],
])('POST /api/disputes/respond %s sends a command that can be hashed', async (_label, extra, evidence) => {
  const { POST } = await import('@/app/api/disputes/respond/route');

  const response = await POST(new NextRequest('https://ep.test/api/disputes/respond', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ep_live_test' },
    body: JSON.stringify({ dispute_id: 'ep_disp_1', response: 'It was delivered.', ...extra }),
  }));

  expect(response.status).toBe(200);
  expect(commands.at(-1)?.input.evidence).toEqual(evidence);
  expect(isCanonicalizable(commands.at(-1)?.input)).toBe(true);
});
