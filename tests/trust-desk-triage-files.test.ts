// SPDX-License-Identifier: Apache-2.0
// The public triage route with the real extractor behind it: an ordinary
// workbook is read, and a hostile or mislabelled file gets the plain "cannot
// read this" answer instead of an error page.

import { deflateRawSync } from 'node:zlib';
import * as xlsx from 'xlsx';
import { beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('@/lib/rate-limit', () => ({
  checkRateLimit: async () => ({ allowed: true, remaining: 4, reset: 60 }),
  getClientIP: () => '203.0.113.25',
}));

const { POST } = await import('../app/api/trust-desk/triage/route.ts');

async function upload(content: Uint8Array | string, filename: string): Promise<{ status: number; body: any }> {
  const form = new FormData();
  form.set('questionnaire', new File([content as any], filename));
  const response = await POST(new Request('https://www.emiliaprotocol.ai/api/trust-desk/triage', { method: 'POST', body: form }) as any);
  return { status: response.status, body: await response.json() };
}

/** One deflated entry that expands far beyond the file. */
function expandingWorkbook(): Buffer {
  const name = Buffer.from('xl/sharedStrings.xml');
  const text = Buffer.from(`<sst>${'<si><t>q</t></si>'.repeat(2_000_000)}</sst>`);
  const data = deflateRawSync(text, { level: 9 });
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(8, 8);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(text.length, 22);
  local.writeUInt16LE(name.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(8, 10);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(text.length, 24);
  central.writeUInt16LE(name.length, 28);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + name.length, 12);
  end.writeUInt32LE(local.length + name.length + data.length, 16);
  return Buffer.concat([local, name, data, central, name, end]);
}

let workbook: Buffer;
beforeAll(() => {
  const book = xlsx.utils.book_new();
  for (const topic of ['Security', 'AI Governance']) {
    xlsx.utils.book_append_sheet(book, xlsx.utils.aoa_to_sheet([
      ['Question', 'Response'],
      ...Array.from({ length: 60 }, (_, i) => [`Do you review ${topic} control number ${i + 1}?`, '']),
    ]), topic);
  }
  workbook = xlsx.write(book, { type: 'buffer', bookType: 'xlsx' });
});

describe('Trust Desk triage route with real files', () => {
  it('sorts the questions of an ordinary workbook', async () => {
    const { status, body } = await upload(workbook, 'questionnaire.xlsx');
    expect(status).toBe(200);
    expect(body).toMatchObject({ total_questions: 120, source_format: 'xlsx' });
  });

  it.each([
    ['a small workbook that expands far beyond its size', () => expandingWorkbook(), 'questionnaire.xlsx'],
    ['a web page named as a workbook', () => '<html><table></table></html>', 'questionnaire.xlsx'],
    ['a new workbook under the old name', () => workbook, 'questionnaire.xls'],
    ['a damaged PDF', () => 'not a pdf', 'questionnaire.pdf'],
  ])('answers 415 for %s', async (_label, content, filename) => {
    const started = performance.now();
    const { status, body } = await upload(content() as any, filename);
    expect(status).toBe(415);
    expect(body.type).toContain('unsupported_format');
    expect(performance.now() - started).toBeLessThan(5_000);
  });
});
