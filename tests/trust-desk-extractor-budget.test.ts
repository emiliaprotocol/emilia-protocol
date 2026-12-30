// SPDX-License-Identifier: Apache-2.0
//
// Regression: the Trust Desk questionnaire extractor is reachable from an
// UNAUTHENTICATED intake route, so one small file must never be able to stop the
// server. Two rules are pinned here. A ZIP container is unpacked under hard
// limits before its parser sees it, and a file must be what its name says. And
// the parser runs in a process of its own with a time and memory ceiling,
// because these libraries can multiply a few kilobytes without compression.
// Every refusal is an ExtractionUnsupportedError (a reviewer looks at it), and
// ordinary questionnaires still read.

import { describe, it, expect, vi } from 'vitest';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { spawn } from 'node:child_process';
import { Readable } from 'node:stream';
import { buffer } from 'node:stream/consumers';
import { crc32, createDeflate, deflateRawSync, deflateSync } from 'node:zlib';
import * as xlsx from 'xlsx';
import { extractQuestions, ExtractionUnsupportedError } from '../lib/trust-desk/extractor.js';

// The real thing, watched: one test looks at what the parser process is given.
vi.mock('node:child_process', async (importOriginal) => {
  const original = await importOriginal<typeof import('node:child_process')>();
  return { ...original, spawn: vi.fn(original.spawn) };
});

function toBuffer(wb: xlsx.WorkBook): Buffer {
  return xlsx.write(wb, { type: 'buffer', bookType: 'xlsx' });
}

function zipWithDeflatedEntry({
  name,
  content,
  claimedUncompressedBytes,
  flags = 0,
}: {
  name: string;
  content: Buffer;
  claimedUncompressedBytes: number;
  flags?: number;
}): Buffer {
  return zipWithDeflatedEntries([{ name, content, claimedUncompressedBytes, flags }]);
}

function zipWithDeflatedEntries(entries: Array<{
  name: string;
  content: Buffer;
  claimedUncompressedBytes: number;
  flags?: number;
  trailingCompressedBytes?: Buffer;
  /** Leave the local sizes open and put these bytes behind the data instead. */
  descriptor?: (values: { crc: number; compressed: number; uncompressed: number }) => Buffer;
  /** Extra field for both headers, or for the local one only. */
  extra?: Buffer;
  localExtra?: Buffer;
  /** The version of the reader each header asks for. */
  version?: { local: number; central: number };
}>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let localOffset = 0;

  for (const entry of entries) {
    const nameBytes = Buffer.from(entry.name, 'utf8');
    const compressed = Buffer.concat([
      deflateRawSync(entry.content),
      entry.trailingCompressedBytes || Buffer.alloc(0),
    ]);
    const flags = entry.flags || (entry.descriptor ? 0x0808 : 0);
    const extra = entry.extra || Buffer.alloc(0);
    const localExtra = entry.localExtra || extra;
    const version = entry.version || { local: 20, central: 20 };
    const crc = entry.descriptor ? crc32(entry.content) : 0;
    const descriptor = entry.descriptor?.({
      crc, compressed: compressed.length, uncompressed: entry.claimedUncompressedBytes,
    }) || Buffer.alloc(0);

    const local = Buffer.alloc(30 + nameBytes.length + localExtra.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(version.local, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(8, 8);
    if (!entry.descriptor) {
      local.writeUInt32LE(compressed.length, 18);
      local.writeUInt32LE(entry.claimedUncompressedBytes, 22);
    }
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(localExtra.length, 28);
    nameBytes.copy(local, 30);
    localExtra.copy(local, 30 + nameBytes.length);

    const central = Buffer.alloc(46 + nameBytes.length + extra.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(version.central, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(entry.claimedUncompressedBytes, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(extra.length, 30);
    central.writeUInt32LE(localOffset, 42);
    nameBytes.copy(central, 46);
    extra.copy(central, 46 + nameBytes.length);

    localParts.push(local, compressed, descriptor);
    centralParts.push(central);
    localOffset += local.length + compressed.length + descriptor.length;
  }

  const centralOffset = localOffset;
  const centralSize = centralParts.reduce((total, part) => total + part.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(centralOffset, 16);

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function signatureOffsets(buf: Buffer, signature: number): number[] {
  const offsets: number[] = [];
  for (let offset = 0; offset <= buf.length - 4; offset++) {
    if (buf.readUInt32LE(offset) === signature) offsets.push(offset);
  }
  return offsets;
}

describe('Trust Desk XLSX extractor parser budget', () => {
  it('parses a normal small questionnaire (legit path preserved)', async () => {
    const ws = xlsx.utils.aoa_to_sheet([
      ['Question', 'Section'],
      ['Do you encrypt customer data at rest?', 'Security'],
      ['Describe your incident response process', 'Operations'],
    ]);
    const wb = xlsx.utils.book_new();
    xlsx.utils.book_append_sheet(wb, ws, 'Questionnaire');

    const result = await extractQuestions({ content: toBuffer(wb), filename: 'q.xlsx' });
    expect(result.source_format).toBe('xlsx');
    expect(result.total_questions).toBe(2);
    expect(result.questions.map((q) => q.text)).toContain('Do you encrypt customer data at rest?');
  });

  it('refuses a workbook with too many sheets (fan-out budget)', async () => {
    const wb = xlsx.utils.book_new();
    for (let i = 0; i < 65; i++) {
      // 65 > MAX_XLSX_SHEETS (64)
      xlsx.utils.book_append_sheet(wb, xlsx.utils.aoa_to_sheet([['cell']]), `S${i}`);
    }
    await expect(extractQuestions({ content: toBuffer(wb), filename: 'bomb.xlsx' })).rejects.toThrow(
      ExtractionUnsupportedError,
    );
  });

  it('refuses a sheet whose column count blows the per-sheet budget', async () => {
    // One row, 4097 columns > MAX_XLSX_COLS_PER_SHEET (4096). Small on disk, but
    // sheet_to_csv on a book this wide is the amplification we refuse to run.
    const ws = xlsx.utils.aoa_to_sheet([new Array(4097).fill('x')]);
    const wb = xlsx.utils.book_new();
    xlsx.utils.book_append_sheet(wb, ws, 'Wide');
    await expect(extractQuestions({ content: toBuffer(wb), filename: 'wide.xlsx' })).rejects.toThrow(
      ExtractionUnsupportedError,
    );
  });
});

// ── Workbooks built part by part, so a test can change exactly one thing ────

const MAIN_NS = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
const OFFICE_RELS = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
const SHEET_DATA = '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Question</t></is></c></row>'
  + '<row r="2"><c r="A2" t="inlineStr"><is><t>Do you encrypt customer data at rest?</t></is></c></row></sheetData>';

type ZipOptions = Partial<Parameters<typeof zipWithDeflatedEntries>[0][number]>;

/** The parts of a minimal workbook with one sheet; `parts` replaces or adds. */
function workbookParts(parts: Record<string, string> = {}): Array<[string, string]> {
  const type = (name: string, kind: string) => (name in parts || kind === 'sheet.main' || kind === 'worksheet'
    ? `<Override PartName="/${name}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.${kind}+xml"/>` : '');
  return Object.entries({
    '[Content_Types].xml': `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/>${type('xl/workbook.xml', 'sheet.main')}${type('xl/worksheets/sheet1.xml', 'worksheet')}${type('xl/sharedStrings.xml', 'sharedStrings')}</Types>`,
    'xl/workbook.xml': `<workbook xmlns="${MAIN_NS}" xmlns:r="${OFFICE_RELS}"><sheets><sheet name="Security" sheetId="1" r:id="rId1"/></sheets></workbook>`,
    'xl/_rels/workbook.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${OFFICE_RELS}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
    'xl/worksheets/sheet1.xml': `<worksheet xmlns="${MAIN_NS}">${SHEET_DATA}</worksheet>`,
    ...parts,
  });
}

function workbook(parts: Record<string, string> = {}, options: ZipOptions = {}): Buffer {
  return zipWithDeflatedEntries(workbookParts(parts).map(([name, text]) => ({
    name, content: Buffer.from(text), claimedUncompressedBytes: Buffer.byteLength(text), ...options,
  })));
}

/** A data descriptor with its signature and with sizes of 4 or 8 bytes. */
const descriptorOf = (sizeBytes: 4 | 8): NonNullable<ZipOptions['descriptor']> => ({ crc, compressed, uncompressed }) => {
  const bytes = Buffer.alloc(8 + 2 * sizeBytes);
  bytes.writeUInt32LE(0x08074b50, 0);
  bytes.writeUInt32LE(crc, 4);
  bytes.writeUInt32LE(compressed, 8);
  bytes.writeUInt32LE(uncompressed, 8 + sizeBytes);
  return bytes;
};
const signedDescriptor = descriptorOf(4);

/** Rows of cells that all hold what `cell` returns. */
function grid(rows: number, columns: string[], cell: (address: string) => string): string {
  return `<sheetData>${Array.from({ length: rows }, (_, row) => (
    `<row r="${row + 1}">${columns.map((column) => cell(`${column}${row + 1}`)).join('')}</row>`
  )).join('')}</sheetData>`;
}

const extract = (content: Buffer, filename: string, parserDeadlineMs?: number) => (
  extractQuestions({ content, filename, ...(parserDeadlineMs ? { parserDeadlineMs } : {}) })
);

async function refusal(content: Buffer, filename: string, parserDeadlineMs?: number): Promise<string> {
  const result = await extract(content, filename, parserDeadlineMs).then(
    (read) => `READ ${read.total_questions} questions`,
    (error) => error,
  );
  expect(result, String(result)).toBeInstanceOf(ExtractionUnsupportedError);
  expect((result as Error).message).toContain('escalate to a human reviewer');
  return (result as Error).message;
}

describe('Trust Desk workbooks: ordinary questionnaires still read', () => {
  it('reads several sheets with a few thousand rows, and every question of them', async () => {
    const book = xlsx.utils.book_new();
    const topics = ['Access Control', 'Encryption', 'Incident Response', 'AI Governance', 'Vendor Risk', 'Privacy'];
    for (const topic of topics) {
      xlsx.utils.book_append_sheet(book, xlsx.utils.aoa_to_sheet([
        ['Ref', 'Question', 'Response', 'Weight'],
        ...Array.from({ length: 800 }, (_, i) => [`${i + 1}`, `How do you review control ${topic} number ${i + 1}?`, i % 3 ? 'Yes' : '', i * 1.1]),
      ]), topic);
    }
    for (const [bookType, filename] of [['xlsx', 'questionnaire.xlsx'], ['biff8', 'questionnaire.xls']] as const) {
      const content = xlsx.write(book, { type: 'buffer', bookType, compression: true });
      const result = await extract(content, filename);
      expect(result.total_questions).toBe(topics.length * 800);
      expect(result.warnings).toEqual([]);
      for (const topic of topics) expect(result.questions.filter((q) => q.section === topic)).toHaveLength(800);
    }
  }, 30_000);

  // How the programs that export questionnaires really write their ZIP records.
  it.each<[string, ZipOptions]>([
    ['LibreOffice and Java: sizes behind the data', { descriptor: signedDescriptor }],
    ['the same without the optional signature', { descriptor: (values) => signedDescriptor(values).subarray(4) }],
    ['Apache POI streaming: 8-byte sizes, version 45 in one header', { flags: 0x0008, version: { local: 45, central: 20 }, descriptor: descriptorOf(8) }],
    ['Ruby caxlsx: version 45 in both headers', { version: { local: 45, central: 45 } }],
    ['Excel: padding in the local header only', { flags: 0x0006, localExtra: Buffer.concat([Buffer.from([0x20, 0xa2, 0x04, 0x01]), Buffer.alloc(0x0104)]) }],
    ['archive tools: a time stamp in both headers', { extra: Buffer.from([0x55, 0x54, 5, 0, 1, 0, 0, 0, 0]) }],
  ])('reads a workbook as written by %s', async (_label, options) => {
    const result = await extract(workbook({}, options), 'questionnaire.xlsx');
    expect(result.questions.map((q) => q.text)).toEqual(['Do you encrypt customer data at rest?']);
    expect(result.questions[0].section).toBe('Security');
  });
});

describe('Trust Desk workbooks: the container is checked before the library sees it', () => {
  const strings = (text: string) => ({ 'xl/sharedStrings.xml': `<sst xmlns="${MAIN_NS}">${text}</sst>` });

  it('refuses a small file whose shared strings expand far beyond it, without parsing it', async () => {
    const bomb = workbook(strings('<si><t>q</t></si>'.repeat(2_000_000)));
    expect(bomb.length).toBeLessThan(100_000);
    const started = performance.now();
    expect(await refusal(bomb, 'questionnaire.xlsx')).toMatch(/ZIP expansion exceeds parser budget/);
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it('refuses the same expansion in any other part, and under a forged size', async () => {
    const wide = `<worksheet xmlns="${MAIN_NS}">${'<row><c><v>1</v></c></row>'.repeat(700_000)}</worksheet>`;
    expect(await refusal(workbook({ 'xl/worksheets/sheet1.xml': wide }), 'q.xlsx')).toMatch(/parser budget/);
    expect(await refusal(workbook({ 'xl/media/note.txt': wide }), 'q.xlsx')).toMatch(/parser budget/);
    const parts = workbookParts(strings('<si><t>q</t></si>'.repeat(2_000_000)));
    const forged = zipWithDeflatedEntries(parts.map(([name, text]) => ({
      name, content: Buffer.from(text), claimedUncompressedBytes: Math.min(Buffer.byteLength(text), 5_000),
    })));
    expect(await refusal(forged, 'q.xlsx')).toMatch(/deflate stream is invalid or exceeds the parser budget/);
  });

  it('refuses many entries that only exceed the limit together', async () => {
    // Repeats just inside the compression window, so each part stays well below
    // the ratio limit and just below the limit for one entry.
    const filler = crypto.randomBytes(12_000).toString('base64').repeat(900);
    const parts = Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`xl/media/part${i}.txt`, filler]));
    const four = workbook(Object.fromEntries(Object.entries(parts).slice(0, 4)));
    expect((await extract(four, 'q.xlsx')).total_questions).toBe(1);
    expect(await refusal(workbook(parts), 'q.xlsx')).toMatch(/ZIP expansion exceeds parser budget/);
  });

  it('refuses sizes behind the data that contradict the directory', async () => {
    for (const [sizeBytes, positions] of [[4, [4, 8, 12]], [8, [4, 8, 12, 16, 20]]] as const) {
      for (const position of positions) {
        const descriptor: ZipOptions['descriptor'] = (values) => {
          const bytes = descriptorOf(sizeBytes)(values);
          bytes.writeUInt32LE((bytes.readUInt32LE(position) + 1) >>> 0, position);
          return bytes;
        };
        expect(await refusal(workbook({}, { descriptor }), 'q.xlsx')).toMatch(/data descriptor does not match/);
      }
    }
    expect(await refusal(workbook({}, { flags: 0x0808 }), 'q.xlsx')).toMatch(/data descriptor does not match/);
  });

  it('refuses ZIP64 sizes, which the library would believe over the checked ones', async () => {
    const extra = Buffer.alloc(20);
    extra.writeUInt16LE(0x0001, 0);
    extra.writeUInt16LE(16, 2);
    extra.writeUInt32LE(5_000_000, 4);
    for (const place of [{ extra }, { localExtra: extra }]) {
      expect(await refusal(workbook({}, { version: { local: 45, central: 45 }, ...place }), 'q.xlsx')).toMatch(/ambiguous ZIP entry metadata/);
    }
    expect(await refusal(workbook({}, { version: { local: 51, central: 20 } }), 'q.xlsx')).toMatch(/ambiguous ZIP entry metadata/);
  });
});

describe('Trust Desk workbooks: a file must be what its name says', () => {
  const page = Buffer.from('<html><table><tr><td>Do you encrypt customer data at rest?</td></tr></table></html>');
  const csv = Buffer.from('Question\nDo you encrypt customer data at rest?\n');
  const oldExcel = () => {
    const book = xlsx.utils.book_new();
    xlsx.utils.book_append_sheet(book, xlsx.utils.aoa_to_sheet([['Question'], ['Do you encrypt customer data at rest?']]), 'S');
    return xlsx.write(book, { type: 'buffer', bookType: 'biff8' });
  };
  const oldWord = () => {
    const file = xlsx.CFB.utils.cfb_new();
    xlsx.CFB.utils.cfb_add(file, '/WordDocument', Buffer.from('Do you encrypt customer data at rest?'));
    return Buffer.from(xlsx.CFB.write(file, { type: 'buffer' }) as Uint8Array);
  };

  it.each([
    ['a web page', 'xlsx', () => page],
    ['plain text', 'xlsx', () => csv],
    ['an old Excel file', 'xlsx', oldExcel],
    ['an OpenDocument package', 'xlsx', () => workbook({ 'META-INF/manifest.xml': '<manifest/>' })],
    ['a Numbers package', 'xlsx', () => workbook({ 'Index/Document.iwa': 'x' })],
    ['a Word document', 'xlsx', () => zipWithDeflatedEntry({ name: 'word/document.xml', content: page, claimedUncompressedBytes: page.length })],
    ['a web page', 'xls', () => page],
    ['plain text', 'xls', () => csv],
    ['a new Excel file', 'xls', () => workbook()],
    ['an old Word file', 'xls', oldWord],
  ])('refuses %s named .%s before parsing', async (_label, extension, content) => {
    expect(await refusal(content(), `questionnaire.${extension}`)).toMatch(/invalid ZIP container|not an Excel/);
  });
});

describe('Trust Desk parsers: a small file cannot take the server with it', () => {
  // Small PDF files built part by part.
  const pdfStream = (dictionary: string, data: Buffer, filter = '/FlateDecode') => Buffer.concat([
    Buffer.from(`<< ${dictionary} /Filter ${filter} /Length ${data.length} >>\nstream\n`), data, Buffer.from('\nendstream'),
  ]);
  const pdf = (contents: Buffer, resources = '', more: Buffer[] = []) => {
    const objects = [
      Buffer.from('<< /Type /Catalog /Pages 2 0 R >>'),
      Buffer.from('<< /Type /Pages /Kids [3 0 R] /Count 1 >>'),
      Buffer.from(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> ${resources} >> >>`),
      contents,
      Buffer.from('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'),
      ...more,
    ];
    let file = Buffer.from('%PDF-1.7\n');
    const offsets = objects.map((object, i) => {
      const offset = file.length;
      file = Buffer.concat([file, Buffer.from(`${i + 1} 0 obj\n`), object, Buffer.from('\nendobj\n')]);
      return `${String(offset).padStart(10, '0')} 00000 n \n`;
    });
    return Buffer.concat([file, Buffer.from(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.join('')}trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${file.length}\n%%EOF`)]);
  };
  const QUESTION = 'BT /F1 12 Tf 72 700 Td (Do you encrypt customer data at rest?) Tj ET\n';

  it('reads an ordinary PDF', async () => {
    const result = await extract(pdf(pdfStream('', deflateSync(Buffer.from(QUESTION)))), 'questionnaire.pdf');
    expect(result.questions.map((q) => q.text)).toEqual(['Do you encrypt customer data at rest?']);
  });

  it('stops a workbook of 2 KB whose one link covers millions of cells, and reads the next file', async () => {
    const wide = workbook({
      'xl/worksheets/sheet1.xml': `<worksheet xmlns="${MAIN_NS}">${SHEET_DATA}<hyperlinks><hyperlink ref="A1:XFD1048576" location="x"/></hyperlinks></worksheet>`,
    });
    expect(wide.length).toBeLessThan(2_500);
    const before = process.memoryUsage.rss();
    expect(await refusal(wide, 'q.xlsx')).toMatch(/memory to read|seconds to read|ended without an answer/);
    expect(process.memoryUsage.rss() - before).toBeLessThan(150 * 1024 * 1024);
    expect((await extract(workbook(), 'q.xlsx')).total_questions).toBe(1);
  }, 30_000);

  it('refuses one long text that very many cells repeat', async () => {
    const text = crypto.randomBytes(3_000).toString('base64');
    const sheet = grid(4_000, ['A', 'B', 'C'], (address) => `<c r="${address}" t="s"><v>0</v></c>`);
    expect(await refusal(workbook({
      'xl/sharedStrings.xml': `<sst xmlns="${MAIN_NS}"><si><t>${text}</t></si></sst>`,
      'xl/worksheets/sheet1.xml': `<worksheet xmlns="${MAIN_NS}">${sheet}</worksheet>`,
    }), 'q.xlsx')).toMatch(/characters of text/);
  }, 30_000);

  it('stops a PDF that expands through two filters', async () => {
    // Compressed as a stream, so that only the parser would have to hold it.
    const blank = Buffer.alloc(1024 * 1024, 0x20);
    const once = await buffer(Readable.from((function* () {
      yield Buffer.from(QUESTION);
      for (let megabyte = 0; megabyte < 900; megabyte++) yield blank;
    })()).pipe(createDeflate({ level: 9 })));
    const file = pdf(pdfStream('', deflateSync(once, { level: 9 }), '[/FlateDecode /FlateDecode]'));
    expect(file.length).toBeLessThan(5_000);
    expect(await refusal(file, 'q.pdf')).toMatch(/memory to read|seconds to read|ended without an answer/);
  }, 60_000);

  /** Forms that draw each other: a small file that keeps the parser busy for good. */
  const endlessPdf = () => {
    const depth = 9;
    const forms = Array.from({ length: depth }, (_, i) => pdfStream(
      `/Type /XObject /Subtype /Form /BBox [0 0 9 9] /Resources << /Font << /F1 5 0 R >> /XObject << /X${i + 1} ${7 + i} 0 R >> >>`,
      deflateSync(Buffer.from(i === depth - 1 ? QUESTION : `/X${i + 1} Do `.repeat(10))),
    ));
    return pdf(pdfStream('', deflateSync(Buffer.from('/X0 Do'))), '/XObject << /X0 6 0 R >>', forms);
  };

  it('stops a PDF whose forms draw each other over and over', async () => {
    const file = endlessPdf();
    expect(file.length).toBeLessThan(5_000);
    const started = performance.now();
    expect(await refusal(file, 'q.pdf', 1_500)).toMatch(/seconds to read|memory to read/);
    expect(performance.now() - started).toBeLessThan(6_000);
  }, 30_000);

  it('reads one document at a time, and an ordinary one still gets its turn', async () => {
    const { spawn: start } = await vi.importActual<typeof import('node:child_process')>('node:child_process');
    let running = 0;
    let most = 0;
    vi.mocked(spawn).mockImplementation(((...args: Parameters<typeof start>) => {
      const child = start(...args);
      running += 1;
      most = Math.max(most, running);
      child.on('close', () => { running -= 1; });
      return child;
    }) as typeof spawn);
    try {
      const file = endlessPdf();
      const [first, second, ordinary] = await Promise.all([
        refusal(file, 'q.pdf', 700), refusal(file, 'q.pdf', 700), extract(workbook(), 'q.xlsx'),
      ]);
      expect([first, second].join()).toMatch(/seconds to read.*seconds to read/);
      expect(ordinary.total_questions).toBe(1);
      expect(most).toBe(1);
    } finally {
      vi.mocked(spawn).mockImplementation(start);
    }
  }, 30_000);

  it('sends a document to the reviewer that waits too long for its turn', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      // One timer each: the deadline of the document being read, and the wait of
      // the next one.
      const timers = (count: number) => vi.waitFor(
        () => expect(vi.getTimerCount()).toBe(count), { interval: 5, timeout: 9_000 },
      );
      const slow = refusal(endlessPdf(), 'q.pdf');
      await timers(1);
      const waiting = refusal(workbook(), 'q.xlsx');
      await timers(2);
      vi.advanceTimersByTime(10_001);
      expect(await Promise.all([slow, waiting])).toEqual([
        expect.stringMatching(/takes longer than 10 seconds/), expect.stringMatching(/busy with other documents/),
      ]);
    } finally {
      vi.useRealTimers();
    }
    expect((await extract(workbook(), 'q.xlsx')).total_questions).toBe(1);
  }, 30_000);

  it('sends what a parser cannot read to the reviewer', async () => {
    expect(await refusal(Buffer.from('not a pdf at all'), 'q.pdf')).toMatch(/could not read it/);
    expect(await refusal(zipWithDeflatedEntry({
      name: 'word/other.xml', content: Buffer.from('<x/>'), claimedUncompressedBytes: 4,
    }), 'q.docx')).toMatch(/could not read it/);
  });

  it('sends the document to the reviewer when no process can be started, and recovers', async () => {
    const node = process.execPath;
    try {
      process.execPath = '/nonexistent/node';
      expect(await refusal(workbook(), 'q.xlsx')).toMatch(/could not start/);
    } finally {
      process.execPath = node;
    }
    expect((await extract(workbook(), 'q.xlsx')).total_questions).toBe(1);
  });

  it('goes on when the server has no file descriptor left for a process', async () => {
    // What Node returns then: a child without pipes, which reports the error a
    // moment later. An error that nobody listens to would end the server.
    vi.mocked(spawn).mockImplementationOnce((() => {
      const child = Object.assign(new EventEmitter(), { kill: () => false });
      setImmediate(() => {
        child.emit('error', new Error('spawn node EMFILE'));
        child.emit('close', -24, null);
      });
      return child;
    }) as unknown as typeof spawn);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    try {
      expect(await refusal(workbook(), 'q.xlsx')).toMatch(/could not start: spawn node EMFILE/);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
    expect((await extract(workbook(), 'q.xlsx')).total_questions).toBe(1);
  });

  it('gives the parser process a memory ceiling and none of the server secrets', async () => {
    vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'a-secret-of-the-server');
    vi.stubEnv('TZ', 'UTC');
    try {
      vi.mocked(spawn).mockClear();
      expect((await extract(workbook(), 'q.xlsx')).total_questions).toBe(1);
      expect(spawn).toHaveBeenCalledTimes(1);
      const [, args, options] = vi.mocked(spawn).mock.calls[0];
      expect(args[0]).toMatch(/^--max-old-space-size=\d+$/);
      expect(options.env).toMatchObject({ TZ: 'UTC' });
      expect(Object.keys(options.env as object).filter((name) => !['LD_LIBRARY_PATH', 'SystemRoot', 'TZ'].includes(name))).toEqual([]);
      expect(JSON.stringify([args, options.env])).not.toContain('a-secret-of-the-server');
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('Trust Desk plain text', () => {
  it('reads a pasted line with a long run of question marks at once', async () => {
    const started = performance.now();
    const result = await extractQuestions({ content: `what ${'?'.repeat(400_000)}x`, filename: 'pasted.txt' });
    expect(performance.now() - started).toBeLessThan(2_000);
    expect(result.total_questions).toBe(1);
  }, 120_000);

  it('still folds repeated question marks at the end into one', async () => {
    const result = await extractQuestions({ content: 'Do you encrypt it???\nIs it on? yes', filename: 'pasted.txt' });
    expect(result.questions.map((q) => q.text)).toEqual(['Do you encrypt it?', 'Is it on? yes']);
  });

  it('reads null in a JSON file as nothing, not as a failure', async () => {
    expect((await extractQuestions({ content: 'null', filename: 'q.json' })).total_questions).toBe(0);
    const result = await extractQuestions({ content: '[null, {"question": "Do you encrypt it?"}]', filename: 'q.json' });
    expect(result.questions.map((q) => q.text)).toEqual(['Do you encrypt it?']);
  });
});

// These formats are read in the server itself, so nothing but their shape bounds
// what they cost.
describe('Trust Desk text formats: rows, lines, items, and text are bounded', () => {
  const QUESTION = 'Do you encrypt customer data at rest?';

  it('reads a file that is padded with millions of blank rows without keeping them', async () => {
    for (const [filename, blank] of [['q.csv', ' ,'], ['q.tsv', ' \t'], ['q.txt', ' ']]) {
      const content = `Question\n${'\n'.repeat(2_500_000)}${`${blank}\r\n`.repeat(500_000)}${QUESTION}\n`;
      const before = process.memoryUsage.rss();
      const result = await extractQuestions({ content, filename });
      expect(process.memoryUsage.rss() - before).toBeLessThan(250 * 1024 * 1024);
      expect(result.questions.map((q) => q.text)).toEqual([QUESTION]);
    }
  }, 60_000);

  it.each([
    ['csv', (count: number) => `Question\n${`${QUESTION}\n`.repeat(count - 1)}`],
    ['tsv', (count: number) => `Question\n${`${QUESTION}\n`.repeat(count - 1)}`],
    ['txt', (count: number) => `${QUESTION}\n`.repeat(count)],
    ['json', (count: number) => JSON.stringify(Array.from({ length: count }, () => QUESTION))],
  ])('sends a .%s file with more than 100,000 of them to the reviewer', async (extension, build) => {
    const filename = `q.${extension}`;
    expect((await extract(Buffer.from(build(100_000)), filename)).total_questions).toBeGreaterThanOrEqual(99_999);
    expect(await refusal(Buffer.from(build(100_001)), filename)).toMatch(/more than 100000 rows, lines, or items/);
  }, 60_000);

  it('sends a row with more than 4,096 fields, or more than 8 million characters, to the reviewer', async () => {
    const row = (fields: number) => Buffer.from(`${'x,'.repeat(fields - 1)}x\n`);
    expect((await extract(row(4_096), 'q.csv')).total_questions).toBe(0);
    expect(await refusal(row(4_097), 'q.csv')).toMatch(/more than 4096 fields/);
    for (const extension of ['csv', 'txt', 'json']) {
      expect(await refusal(Buffer.alloc(8 * 1024 * 1024 + 1, 0x20), `q.${extension}`)).toMatch(/characters of text/);
    }
  });
});

describe('Trust Desk DOCX extractor parser budget', () => {
  const questionDocument = Buffer.from(
    '<?xml version="1.0" encoding="UTF-8"?>'
      + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
      + '<w:body><w:p><w:r><w:t>Do you encrypt customer data at rest?</w:t></w:r></w:p></w:body>'
      + '</w:document>',
  );

  it('parses a normal small DOCX (legit path preserved)', async () => {
    const buf = zipWithDeflatedEntry({
      name: 'word/document.xml',
      content: questionDocument,
      claimedUncompressedBytes: questionDocument.length,
    });

    const result = await extractQuestions({ content: buf, filename: 'q.docx' });
    expect(result.source_format).toBe('docx');
    expect(result.questions.map((q) => q.text)).toContain('Do you encrypt customer data at rest?');
  });

  it('rejects a deflate stream whose actual expansion exceeds its small size claim', async () => {
    const buf = zipWithDeflatedEntry({
      name: 'word/document.xml',
      content: Buffer.alloc(16 * 1024 * 1024 + 1, 0x41),
      claimedUncompressedBytes: 1,
    });

    await expect(extractQuestions({ content: buf, filename: 'forged-size.docx' })).rejects.toThrow(
      ExtractionUnsupportedError,
    );
  });

  it('rejects bounded deflate output whose actual size differs from its claim', async () => {
    const buf = zipWithDeflatedEntry({
      name: 'word/document.xml',
      content: questionDocument,
      claimedUncompressedBytes: 1,
    });

    await expect(extractQuestions({ content: buf, filename: 'size-mismatch.docx' })).rejects.toThrow(
      ExtractionUnsupportedError,
    );
  });

  it('rejects data-descriptor entries instead of accepting ambiguous local sizes', async () => {
    const buf = zipWithDeflatedEntry({
      name: 'word/document.xml',
      content: questionDocument,
      claimedUncompressedBytes: questionDocument.length,
      flags: 0x0008,
    });

    await expect(extractQuestions({ content: buf, filename: 'descriptor.docx' })).rejects.toThrow(
      ExtractionUnsupportedError,
    );
  });

  it('rejects local metadata that disagrees with the central directory', async () => {
    const buf = zipWithDeflatedEntry({
      name: 'word/document.xml',
      content: questionDocument,
      claimedUncompressedBytes: questionDocument.length,
    });
    // Change only the local compression method; the central record still says
    // deflate. The verifier must reject before Mammoth chooses which metadata
    // to trust.
    buf.writeUInt16LE(0, 8);

    await expect(extractQuestions({ content: buf, filename: 'metadata-split.docx' }))
      .rejects.toThrow(/ambiguous ZIP entry metadata/);
  });

  it('rejects two central entries that alias the same local byte range', async () => {
    const buf = zipWithDeflatedEntries([
      { name: 'word/a.xml', content: questionDocument, claimedUncompressedBytes: questionDocument.length },
      { name: 'word/b.xml', content: questionDocument, claimedUncompressedBytes: questionDocument.length },
    ]);
    const central = signatureOffsets(buf, 0x02014b50);
    expect(central).toHaveLength(2);
    // Point the second central record at the first local header and make its
    // name agree, so only the explicit overlap/alias check can accept/refuse it.
    buf.writeUInt32LE(buf.readUInt32LE(central[0] + 42), central[1] + 42);
    Buffer.from('word/a.xml').copy(buf, central[1] + 46);

    await expect(extractQuestions({ content: buf, filename: 'aliased-entry.docx' }))
      .rejects.toThrow(/overlapping ZIP entries/);
  });

  it('rejects a valid deflate stream followed by unconsumed trailing bytes', async () => {
    const buf = zipWithDeflatedEntries([{
      name: 'word/document.xml',
      content: questionDocument,
      claimedUncompressedBytes: questionDocument.length,
      trailingCompressedBytes: Buffer.from([0xde, 0xad, 0xbe, 0xef]),
    }]);

    await expect(extractQuestions({ content: buf, filename: 'trailing-stream.docx' }))
      .rejects.toThrow(/deflate stream length does not match/);
  });

  it('rejects aggregate advertised expansion above the whole-document ceiling', async () => {
    // Random input stays close to its compressed size, keeping every entry
    // below the 200x per-entry ratio while five 16 MiB claims exceed 64 MiB in
    // aggregate. Preflight must refuse before any stream is inflated.
    const incompressible = crypto.randomBytes(96 * 1024);
    const buf = zipWithDeflatedEntries(Array.from({ length: 5 }, (_, index) => ({
      name: `word/media/blob${index}.bin`,
      content: incompressible,
      claimedUncompressedBytes: 16 * 1024 * 1024,
    })));

    await expect(extractQuestions({ content: buf, filename: 'aggregate-overflow.docx' }))
      .rejects.toThrow(/ZIP expansion exceeds parser budget/);
  });

  it('rejects a ZIP entry whose advertised expansion exceeds the budget', async () => {
    // Minimal ZIP central directory with a 4 GiB uncompressed entry. The
    // preflight must reject before mammoth receives the archive.
    const centralOffset = 0;
    const centralSize = 46;
    const eocdOffset = centralSize;
    const buf = Buffer.alloc(centralSize + 22);
    buf.writeUInt32LE(0x02014b50, 0);
    buf.writeUInt32LE(0xffffffff, 24);
    buf.writeUInt32LE(1, 20);
    buf.writeUInt32LE(1, 42);
    buf.writeUInt32LE(0x06054b50, eocdOffset);
    buf.writeUInt16LE(1, eocdOffset + 8);
    buf.writeUInt16LE(1, eocdOffset + 10);
    buf.writeUInt32LE(centralSize, eocdOffset + 12);
    buf.writeUInt32LE(centralOffset, eocdOffset + 16);

    await expect(extractQuestions({ content: buf, filename: 'bomb.docx' })).rejects.toThrow(
      ExtractionUnsupportedError,
    );
  });
});
