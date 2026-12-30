/**
 * AI Trust Desk — questionnaire extractor.
 *
 * @license Apache-2.0
 *
 * Turns an uploaded questionnaire into a normalized question list:
 *   { id, text, section, requires_freeform, extraction_confidence, locator }
 *
 * Native (zero-dependency) parsers cover the formats security questionnaires
 * actually arrive in for a fast lane: .csv .tsv .md .markdown .txt .json.
 * Binary formats (.xlsx .xls .pdf .docx) are handled via OPTIONAL dynamic
 * imports — if the parsing library isn't installed, extraction throws
 * ExtractionUnsupportedError and the pipeline escalates to a human reviewer
 * with a precise reason instead of silently dropping the file.
 *
 * The file comes from anybody, so its size says nothing about what it costs to
 * read. Two rules bound that cost for every binary format:
 *   1. A ZIP container (.xlsx, .docx) is unpacked here first, under hard
 *      limits, before its parser sees it. A file must really be what its name
 *      says.
 *   2. The parser runs in a short-lived process of its own with a time and
 *      memory ceiling. These libraries can multiply a few kilobytes without any
 *      compression (one hyperlink over a million cells, PDF forms that draw
 *      each other), so no check in front of them can be complete.
 * Whatever goes over a limit, and whatever the parser cannot read, ends as an
 * ExtractionUnsupportedError: a reviewer looks at it.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import type { Readable } from 'node:stream';
import { inflateRawSync } from 'node:zlib';
import { sha256 } from '../crypto.js';

export class ExtractionUnsupportedError extends Error {
  format: string;

  constructor(format: string, detail: string) {
    super(`extraction unsupported for ${format}: ${detail}`);
    this.name = 'ExtractionUnsupportedError';
    this.format = format;
  }
}

const NATIVE_FORMATS = new Set(['csv', 'tsv', 'md', 'markdown', 'txt', 'text', 'json']);

// Hard extraction cap (defense-in-depth, T7). The HTTP intake route already caps
// uploads at 25 MB, but the binary parsers (pdf-parse, xlsx, mammoth) can be
// reached from any caller of extractQuestions — and a multi-hundred-MB or
// decompression-bomb document is a resource-exhaustion vector regardless of the
// edge limit. Every code path that extracts is bounded here.
const MAX_EXTRACT_BYTES = 20 * 1024 * 1024; // 20 MB

// Text a document may hold, in characters. One long string that many cells share
// counts every time. 40,000 rows of questions hold about 5 million.
const MAX_DOCUMENT_TEXT = 8 * 1024 * 1024;

// XLSX parser budget (defense-in-depth against cell-count amplification).
// MAX_EXTRACT_BYTES only bounds the COMPRESSED input. Bound the workbook SHAPE
// explicitly and refuse (fail-closed, escalate to a reviewer) before
// materializing the whole book as CSV. Limits are generous for real security
// questionnaires (hundreds of rows, a handful of columns, a few sheets).
const MAX_XLSX_SHEETS = 64;
const MAX_XLSX_ROWS_PER_SHEET = 100_000;
const MAX_XLSX_COLS_PER_SHEET = 4_096;
const MAX_XLSX_TOTAL_CELLS = 2_000_000;

// The text formats are read in the server itself, not in a parser process, so
// their shape is bounded too: rows, lines or list items that hold text. Each of
// them takes many times its own size in memory.
const MAX_TEXT_ITEMS = MAX_XLSX_ROWS_PER_SHEET;

// DOCX and XLSX are ZIP containers. Their parsers safely read normal documents,
// but must not be the first code to inflate an attacker-controlled archive.
// Parse both central and local records, then independently inflate every deflate
// stream under hard output limits before handing the buffer to the parser.
const MAX_ZIP_ENTRIES = 2_048;
const MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024;
const MAX_ZIP_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024;
const MAX_ZIP_COMPRESSION_RATIO = 200;

// Ceiling for one parser process. A questionnaire of several sheets and a few
// thousand rows needs about a second and 100 MB; 40,000 rows need 210 MB.
const PARSER_DEADLINE_MS = 10_000;
const PARSER_MEMORY_MB = 384;
const PARSER_MEMORY_CHECK_MS = 50;
// Documents read at the same time, so that the ceiling above is also the most
// that all of them take together. Further ones wait, at most one deadline.
const MAX_PARSER_PROCESSES = 1;
// What a parser process may see of the server's environment: where the runtime
// finds its libraries and which time zone dates are written in. No secrets.
const PARSER_ENVIRONMENT = ['LD_LIBRARY_PATH', 'SystemRoot', 'TZ'];

// A raw question as produced by any of the format-specific parsers, before
// normalization (id assignment, whitespace collapsing, freeform/confidence
// scoring).
type RawQuestion = {
  text: string;
  section: string;
  locator: string;
};

// The normalized shape returned to callers of extractQuestions.
type NormalizedQuestion = {
  id: string;
  text: string;
  section: string;
  requires_freeform: boolean;
  extraction_confidence: number;
  locator: string | null;
};

/**
 * @param opts.filePath path to the questionnaire on disk
 * @param opts.content raw content (alternative to filePath)
 * @param opts.filename original filename (drives format detection)
 * @param opts.parserDeadlineMs time a binary parser may take, for a caller that
 *   has less of it; it can only shorten the built-in deadline
 */
export async function extractQuestions({
  filePath,
  content,
  filename,
  parserDeadlineMs = PARSER_DEADLINE_MS,
}: {
  filePath?: string;
  content?: Buffer | string;
  filename?: string;
  parserDeadlineMs?: number;
} = {}): Promise<{
  source_format: string;
  total_questions: number;
  questions: NormalizedQuestion[];
  warnings: string[];
  source_sha256: string;
}> {
  const name = filename || (filePath ? path.basename(filePath) : 'questionnaire.txt');
  const format = detectFormat(name);
  const raw =
    content != null
      ? content
      : filePath
        ? fs.readFileSync(filePath)
        : (() => {
            throw new Error('extractQuestions: filePath or content required');
          })();

  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw), 'utf8');
  if (buf.length > MAX_EXTRACT_BYTES) {
    throw new ExtractionUnsupportedError(
      format,
      `document is ${buf.length} bytes, over the ${MAX_EXTRACT_BYTES}-byte extraction cap — escalate to a human reviewer`,
    );
  }
  const source_sha256 = sha256(buf.toString('utf8'));
  const warnings = [];
  const deadlineMs = Math.min(parserDeadlineMs, PARSER_DEADLINE_MS);

  let questions;
  if (NATIVE_FORMATS.has(format)) {
    const text = buf.toString('utf8');
    if (text.length > MAX_DOCUMENT_TEXT) {
      throw forReviewer(format, `document holds more than ${MAX_DOCUMENT_TEXT} characters of text`);
    }
    questions = extractNative(format, text, warnings);
  } else if (format === 'xlsx' || format === 'xls') {
    questions = await extractWorkbook(format, buf, warnings, deadlineMs);
  } else if (format === 'pdf') {
    questions = await extractPdf(buf, warnings, deadlineMs);
  } else if (format === 'docx') {
    questions = await extractDocx(buf, warnings, deadlineMs);
  } else {
    throw new ExtractionUnsupportedError(format, 'unknown file format');
  }

  // Normalize + assign ids.
  const normalized = questions
    .map((q, i) => normalizeQuestion(q, i))
    .filter((q) => q.text.length >= 8); // drop fragments

  return {
    source_format: format,
    total_questions: normalized.length,
    questions: normalized,
    warnings,
    source_sha256,
  };
}

// ── Format detection ──────────────────────────────────────────────────────

function detectFormat(filename: string): string {
  const ext = path.extname(filename).toLowerCase().replace('.', '');
  return ext || 'txt';
}

// ── Native parsers ─────────────────────────────────────────────────────────

function extractNative(format: string, text: string, warnings: string[]): RawQuestion[] {
  switch (format) {
    case 'csv':
      return extractDelimited(format, text, ',', warnings);
    case 'tsv':
      return extractDelimited(format, text, '\t', warnings);
    case 'json':
      return extractJson(text, warnings);
    case 'md':
    case 'markdown':
    case 'txt':
    case 'text':
    default:
      return extractText(format, text, warnings);
  }
}

/**
 * Markdown / plain text: a question is a line ending in '?', a numbered/
 * bulleted list item, or a line under a "## Section" heading. Section headings
 * are tracked so each question carries its section.
 */
function extractText(format: string, text: string, warnings: string[]): RawQuestion[] {
  const out: RawQuestion[] = [];
  let section = '';
  for (const line of linesOf(text)) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const heading = trimmed.match(/^#{1,6}\s+(.*)$/);
    if (heading) {
      section = heading[1].replace(/^[\d.]+\s*/, '').trim();
      continue;
    }

    // Numbered or bulleted list item, or a line that reads as a question.
    const listItem = trimmed.match(/^(?:[-*]|\d+[.)])\s+(.*)$/);
    const candidate = listItem ? listItem[1].trim() : trimmed;

    const looksLikeQuestion =
      candidate.endsWith('?') ||
      /^(describe|explain|do you|does your|how|what|list|provide|are |is |can |has |have |which|where|when)/i.test(
        candidate,
      );

    if (looksLikeQuestion && candidate.length >= 8) {
      if (out.length >= MAX_TEXT_ITEMS) throw tooManyItems(format);
      out.push({ text: oneQuestionMark(candidate), section, locator: `line` });
    }
  }
  if (out.length === 0) warnings.push('no questions detected in text/markdown body');
  return out;
}

/** The lines of a text, one at a time, so that no list of all of them is needed. */
function* linesOf(text: string): Generator<string> {
  let start = 0;
  for (let end = text.indexOf('\n'); end !== -1; end = text.indexOf('\n', start)) {
    yield text.slice(start, end);
    start = end + 1;
  }
  yield text.slice(start);
}

/**
 * "Really???" -> "Really?". A loop, because the pattern /\?+$/ retries from every
 * question mark of a long run that something else follows, and one pasted line
 * then takes minutes.
 */
function oneQuestionMark(text: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === '?') end--;
  return end < text.length ? `${text.slice(0, end)}?` : text;
}

/**
 * Delimited (CSV/TSV): find the question column (header matches
 * question|control|requirement|ask, else the column with the longest average
 * cell text). Each data row becomes one question.
 */
function extractDelimited(format: string, text: string, delim: string, warnings: string[]): RawQuestion[] {
  const rows = parseDelimited(format, text, delim);
  if (rows.length === 0) {
    warnings.push('empty delimited file');
    return [];
  }
  const header = rows[0].map((h) => h.toLowerCase().trim());
  let qCol = header.findIndex((h) => /question|control|requirement|\bask\b|item|prompt/.test(h));
  let sectionCol = header.findIndex((h) => /section|category|domain|area|topic/.test(h));

  let dataRows = rows.slice(1);
  if (qCol === -1) {
    // No obvious header: treat all rows as data, pick the widest column.
    dataRows = rows;
    qCol = widestColumn(rows);
    warnings.push(`no question-column header found; using column ${qCol} by width`);
  }

  return dataRows
    .filter((r) => (r[qCol] || '').trim().length >= 8)
    .map((r, i) => ({
      text: (r[qCol] || '').trim(),
      section: sectionCol !== -1 ? (r[sectionCol] || '').trim() : '',
      locator: `row ${i + 2}`,
    }));
}

function extractJson(text: string, warnings: string[]): RawQuestion[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    warnings.push('invalid JSON');
    return [];
  }
  // Accept: [{question}], [{text}], {questions:[...]}, ["string", ...]
  // `parsed` is genuinely unknown-shaped attacker/customer JSON. A null, here or
  // as an item below, reads as an object without members.
  parsed ??= {};
  let arr: unknown[] = [];
  if (Array.isArray(parsed)) arr = parsed;
  else if (Array.isArray((parsed as { questions?: unknown }).questions))
    arr = (parsed as { questions: unknown[] }).questions;
  else if (Array.isArray((parsed as { items?: unknown }).items))
    arr = (parsed as { items: unknown[] }).items;
  else {
    warnings.push('JSON shape not recognized (expected array or {questions:[]})');
    return [];
  }
  if (arr.length > MAX_TEXT_ITEMS) throw tooManyItems('json');
  return arr.map((item, i): RawQuestion => {
    if (typeof item === 'string') return { text: item.trim(), section: '', locator: `[${i}]` };
    const obj = (item ?? {}) as { question?: unknown; text?: unknown; q?: unknown; section?: unknown; category?: unknown };
    return {
      text: String(obj.question || obj.text || obj.q || '').trim(),
      section: String(obj.section || obj.category || '').trim(),
      locator: `[${i}]`,
    };
  });
}

// ── Optional binary parsers (dynamic import, escalate if missing) ───────────

/** The refusal that sends a document to a reviewer. */
function forReviewer(format: string, detail: string): ExtractionUnsupportedError {
  return new ExtractionUnsupportedError(format, `${detail} — escalate to a human reviewer`);
}

function tooManyItems(format: string): ExtractionUnsupportedError {
  return forReviewer(format, `document holds more than ${MAX_TEXT_ITEMS} rows, lines, or items`);
}

async function extractWorkbook(
  format: 'xlsx' | 'xls', buf: Buffer, warnings: string[], deadlineMs: number,
): Promise<RawQuestion[]> {
  checkWorkbookContainer(format, buf);
  try {
    // Externalized via next.config serverExternalPackages — traced, not bundled.
    await import('xlsx');
  } catch {
    throw new ExtractionUnsupportedError(
      format,
      'the "xlsx" package is not installed — escalate to a human reviewer or `npm i xlsx`',
    );
  }
  const sheets: Array<{ name: string; csv: string }> = await runParser(format, 'workbook', buf, deadlineMs);
  const out: RawQuestion[] = [];
  for (const { name, csv } of sheets) {
    const qs = extractDelimited(format, csv, ',', warnings);
    qs.forEach((q) => out.push({ ...q, section: q.section || name }));
  }
  return out;
}

async function extractPdf(buf: Buffer, warnings: string[], deadlineMs: number): Promise<RawQuestion[]> {
  try {
    await import('pdf-parse');
  } catch {
    throw new ExtractionUnsupportedError(
      'pdf',
      'the "pdf-parse" package is not installed — escalate to a human reviewer or `npm i pdf-parse`',
    );
  }
  return extractText('pdf', await runParser('pdf', 'pdf', buf, deadlineMs), warnings);
}

async function extractDocx(buf: Buffer, warnings: string[], deadlineMs: number): Promise<RawQuestion[]> {
  checkZipContainer(buf, 'docx');
  try {
    await import('mammoth');
  } catch {
    throw new ExtractionUnsupportedError(
      'docx',
      'the "mammoth" package is not installed — escalate to a human reviewer or `npm i mammoth`',
    );
  }
  return extractText('docx', await runParser('docx', 'docx', buf, deadlineMs), warnings);
}

// ── What a workbook must be ─────────────────────────────────────────────────

/** Every Excel 97-2003 file is an OLE compound file and starts with this. */
const OLE_SIGNATURE = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
/**
 * The directory of a compound file names its streams in UTF-16. Excel keeps the
 * cells in "Workbook", Excel 5 and 95 in "Book"; Word, Outlook, and encrypted
 * files have neither.
 */
const XLS_STREAM_NAMES = ['Workbook', 'Book'].map((name) => Buffer.from(name, 'utf16le'));
/** Parts that make the library read a ZIP as OpenDocument, UOF, or Numbers. */
const OTHER_ZIP_FORMATS = ['meta-inf/manifest.xml', 'objectdata.xml', 'index/document.iwa'];

/**
 * The spreadsheet library decides by content what it parses, whatever the file
 * is called: web pages, databases, text, other office formats. Only the format
 * the name promises gets as far as the library.
 */
function checkWorkbookContainer(format: 'xlsx' | 'xls', buf: Buffer): void {
  if (format === 'xls') {
    if (!buf.subarray(0, OLE_SIGNATURE.length).equals(OLE_SIGNATURE)
        || !XLS_STREAM_NAMES.some((name) => buf.includes(name))) {
      throw forReviewer('xls', 'the file is not an Excel 97-2003 workbook');
    }
    return;
  }
  const names = new Set(checkZipContainer(buf, 'xlsx')
    .map((name) => name.replaceAll('\\', '/').replace(/^\//, '').toLowerCase()));
  if (!names.has('[content_types].xml') || !names.has('xl/workbook.xml')
      || OTHER_ZIP_FORMATS.some((name) => names.has(name))) {
    throw forReviewer('xlsx', 'the ZIP container is not an Excel workbook');
  }
}

// ── The parser process ──────────────────────────────────────────────────────

/**
 * What the parser process runs: the document on standard input, one JSON answer
 * on descriptor 3. Standard output and error go nowhere, so a hostile file can
 * neither forge an answer through a library's messages nor fill the log.
 *
 * Plain JavaScript in a string on purpose: a bundler cannot rewrite it, and it
 * adds no file to the deployment. The process finds the packages from the
 * working directory, which is the application root in every supported
 * deployment; the import() calls above are what puts them into the deployment.
 */
const PARSER_PROGRAM = String.raw`
'use strict';
const { readFileSync, writeFileSync } = require('node:fs');
const { Worker } = require('node:worker_threads');
const { kind, limits, lifetimeMs } = JSON.parse(process.argv[1]);
// Ends this process even when the server that started it is gone. It takes a
// thread, because a parser that never returns would hold up a timer here.
new Worker('setTimeout(() => process.kill(process.pid, "SIGKILL"), ' + lifetimeMs + ')', { eval: true }).unref();
const data = readFileSync(0);
const refuse = (detail) => { throw Object.assign(new Error(detail), { refusal: true }); };
const checkText = (characters) => {
  if (characters > limits.text) refuse('document holds more than ' + limits.text + ' characters of text');
};

const read = {
  async workbook() {
    const xlsx = await import('xlsx');
    // Limited read: dense avoids a giant sparse allocation, and sheetRows caps
    // the rows materialized per sheet DURING the parse (one past the budget so a
    // sheet that overflows is detected, not silently truncated).
    const book = xlsx.read(data, { type: 'buffer', dense: true, sheetRows: limits.rows + 1 });
    const names = book.SheetNames || [];
    if (names.length > limits.sheets) {
      refuse('workbook has ' + names.length + ' sheets, over the ' + limits.sheets + '-sheet parser budget');
    }
    // Bound rows*cols per sheet, the aggregate cell count, and the text of all
    // cells BEFORE sheet_to_csv writes every one of them out.
    let cells = 0;
    let characters = 0;
    for (const name of names) {
      const sheet = book.Sheets[name];
      if (!sheet || !sheet['!ref']) continue;
      const range = xlsx.utils.decode_range(sheet['!ref']);
      const rows = range.e.r - range.s.r + 1;
      const cols = range.e.c - range.s.c + 1;
      if (rows > limits.rows || cols > limits.cols) {
        refuse('sheet "' + String(name).slice(0, 60) + '" is ' + rows + 'x' + cols
          + ', over the ' + limits.rows + 'x' + limits.cols + ' parser budget');
      }
      cells += rows * cols;
      if (cells > limits.cells) refuse('workbook exceeds the ' + limits.cells + '-cell parser budget');
      for (const row of sheet['!data'] || []) {
        for (const cell of row || []) if (cell) characters += String(cell.w ?? cell.v ?? '').length;
        checkText(characters);
      }
    }
    return names.map((name) => ({ name, csv: xlsx.utils.sheet_to_csv(book.Sheets[name]) }));
  },
  async pdf() {
    // pdf-parse v2: named export PDFParse, instance API new PDFParse({ data }).getText().
    const { PDFParse } = await import('pdf-parse');
    const { text = '' } = await new PDFParse({ data }).getText();
    checkText(text.length);
    return text;
  },
  async docx() {
    const mammoth = await import('mammoth');
    const { value } = await mammoth.extractRawText({ buffer: data });
    checkText(value.length);
    return value;
  },
};

const answer = (message) => { writeFileSync(3, JSON.stringify(message)); process.exit(0); };
read[kind]().then(
  (value) => answer({ value }),
  (error) => answer({
    refused: error?.refusal ? error.message : 'the parser could not read it: ' + String(error?.message).slice(0, 200),
  }),
);
`;

let runningParsers = 0;
const waitingForParser: Array<() => void> = [];

/** Take a parser place; false when none comes free within a deadline. */
function takeParserPlace(): Promise<boolean> {
  if (runningParsers < MAX_PARSER_PROCESSES) {
    runningParsers += 1;
    return Promise.resolve(true);
  }
  return new Promise((resolve) => {
    const start = () => { clearTimeout(timer); resolve(true); };
    const timer = setTimeout(() => {
      waitingForParser.splice(waitingForParser.indexOf(start), 1);
      resolve(false);
    }, PARSER_DEADLINE_MS);
    waitingForParser.push(start);
  });
}

/** Hand the place to the document that has waited longest, or give it up. */
function leaveParserPlace(): void {
  const next = waitingForParser.shift();
  if (next) next();
  else runningParsers -= 1;
}

/**
 * Read one document in a process of its own and stop that process at the
 * deadline or the memory ceiling. Whatever happens in there, the server goes on
 * and the caller gets the text or a refusal for a reviewer.
 */
async function runParser(
  format: string, kind: 'workbook' | 'pdf' | 'docx', buf: Buffer, deadlineMs: number,
): Promise<any> {
  if (!await takeParserPlace()) throw forReviewer(format, 'the parser is busy with other documents');
  try {
    return await readInParserProcess(format, kind, buf, deadlineMs);
  } catch (error) {
    if (error instanceof ExtractionUnsupportedError) throw error;
    // The host refused to start a process at all.
    throw forReviewer(format, `the parser could not start: ${(error as Error).message}`);
  } finally {
    leaveParserPlace();
  }
}

function readInParserProcess(format: string, kind: string, buf: Buffer, deadlineMs: number): Promise<any> {
  return new Promise((resolve, reject) => {
    const limits = {
      sheets: MAX_XLSX_SHEETS,
      rows: MAX_XLSX_ROWS_PER_SHEET,
      cols: MAX_XLSX_COLS_PER_SHEET,
      cells: MAX_XLSX_TOTAL_CELLS,
      text: MAX_DOCUMENT_TEXT,
    };
    const environment = PARSER_ENVIRONMENT.filter((name) => process.env[name] !== undefined);
    const child = spawn(
      process.execPath,
      [
        `--max-old-space-size=${PARSER_MEMORY_MB}`, '-e', PARSER_PROGRAM,
        // A second more than the deadline below, which can say what happened.
        JSON.stringify({ kind, limits, lifetimeMs: deadlineMs + 1_000 }),
      ],
      {
        env: Object.fromEntries(environment.map((name) => [name, process.env[name]])) as NodeJS.ProcessEnv,
        stdio: ['pipe', 'ignore', 'ignore', 'pipe'],
      },
    );
    let stopped: string | null = null;
    const stop = (detail: string) => {
      stopped ??= detail;
      child.kill('SIGKILL');
    };
    // Listen before anything else. A server without a free file descriptor gets
    // a child that has no pipes and reports it later, as an 'error' event that
    // ends the whole server when nobody listens.
    child.on('error', (error) => { stopped ??= `the parser could not start: ${error.message}`; });
    child.on('close', (code, signal) => {
      clearTimeout(deadline);
      clearInterval(memory);
      let answer: { value?: unknown; refused?: string } = {};
      try { answer = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* no complete answer */ }
      if (stopped === null && answer.value !== undefined) {
        resolve(answer.value);
        return;
      }
      reject(forReviewer(format, stopped ?? answer.refused ?? `the parser ended without an answer (${signal ?? code})`));
    });
    const deadline = setTimeout(
      () => stop(`the document takes longer than ${deadlineMs / 1000} seconds to read`),
      deadlineMs,
    );
    // The heap flag above does not count buffers, so watch the whole process.
    // Where /proc does not exist, the flag and the deadline remain.
    const memory = setInterval(() => {
      let status = '';
      try { status = fs.readFileSync(`/proc/${child.pid}/status`, 'utf8'); } catch { return; }
      if (Number(/VmRSS:\s+(\d+)/.exec(status)?.[1]) > PARSER_MEMORY_MB * 1024) {
        stop(`the document needs more than ${PARSER_MEMORY_MB} MB of memory to read`);
      }
    }, PARSER_MEMORY_CHECK_MS);

    const chunks: Buffer[] = [];
    let received = 0;
    const output = child.stdio?.[3] as Readable | undefined;
    output?.on('data', (chunk: Buffer) => {
      received += chunk.length;
      // Six bytes are the most JSON needs for one character of allowed text.
      if (received > MAX_DOCUMENT_TEXT * 6) stop('the parser answered with too much text');
      else chunks.push(chunk);
    });
    // A pipe may break when the process ends early; its end says why.
    output?.on('error', () => {});
    child.stdin?.on('error', () => {});
    child.stdin?.end(buf);
  });
}

// ── The ZIP container check shared by .docx and .xlsx ───────────────────────

type ZipEntry = {
  compressionMethod: 0 | 8;
  compressedBytes: number;
  uncompressedBytes: number;
  localHeaderOffset: number;
  dataOffset: number;
  dataEnd: number;
  /** End of everything that belongs to the entry, its data descriptor included. */
  entryEnd: number;
};

/**
 * Unpack a ZIP container once under hard limits, before the parser it is meant
 * for sees it, and return the names of its entries. Throws unless every record
 * is unambiguous and every entry expands to exactly the size it claims, within
 * the per-entry, total, and ratio limits.
 *
 * Workbooks come out of many programs, so two things are accepted in .xlsx files
 * that the .docx path refuses, as it always has. LibreOffice and most Java
 * programs write the sizes behind the data (flag bit 3); that is accepted when
 * they repeat the central directory exactly. Apache POI and Ruby programs ask
 * for a reader of version 45, which knows ZIP64; that is accepted, ZIP64 sizes
 * are not.
 */
function checkZipContainer(buf: Buffer, format: 'docx' | 'xlsx'): string[] {
  const EOCD_SIG = 0x06054b50;
  const CENTRAL_SIG = 0x02014b50;
  const LOCAL_SIG = 0x04034b50;
  const EOCD_BYTES = 22;
  const CENTRAL_BYTES = 46;
  const LOCAL_BYTES = 30;
  const DESCRIPTOR_FLAG = 0x0008;
  // We support only the classic ZIP features office documents need: stored or
  // deflated, optionally with deflate tuning bits and UTF-8 names. A data
  // descriptor leaves the local sizes open until after inflation, so it is
  // allowed only where it is itself compared with the directory below, never
  // resolved the way some parser would fall back.
  const ALLOWED_FLAGS = 0x0806 | (format === 'xlsx' ? DESCRIPTOR_FLAG : 0);

  const maxSearch = Math.max(0, buf.length - (EOCD_BYTES + 0xffff));
  let eocd = -1;
  for (let i = buf.length - EOCD_BYTES; i >= maxSearch; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG
        && i + EOCD_BYTES + buf.readUInt16LE(i + 20) === buf.length) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw forReviewer(format, 'invalid ZIP container');

  const diskNumber = buf.readUInt16LE(eocd + 4);
  const centralDisk = buf.readUInt16LE(eocd + 6);
  const entriesOnDisk = buf.readUInt16LE(eocd + 8);
  const entries = buf.readUInt16LE(eocd + 10);
  const centralSize = buf.readUInt32LE(eocd + 12);
  const centralOffset = buf.readUInt32LE(eocd + 16);
  const centralEnd = centralOffset + centralSize;
  if (diskNumber !== 0 || centralDisk !== 0 || entriesOnDisk !== entries
      || entries === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff
      || entries > MAX_ZIP_ENTRIES || centralSize < entries * CENTRAL_BYTES
      || centralEnd !== eocd) {
    throw forReviewer(format, 'ZIP directory exceeds parser budget');
  }

  let offset = centralOffset;
  let claimedTotalUncompressed = 0;
  const names: string[] = [];
  const parsedEntries: ZipEntry[] = [];
  for (let i = 0; i < entries; i++) {
    if (offset + CENTRAL_BYTES > centralEnd || buf.readUInt32LE(offset) !== CENTRAL_SIG) {
      throw forReviewer(format, 'invalid ZIP central directory');
    }
    const versionNeeded = buf.readUInt16LE(offset + 6);
    const flags = buf.readUInt16LE(offset + 8);
    const compressionMethod = buf.readUInt16LE(offset + 10);
    const crc32 = buf.readUInt32LE(offset + 16);
    const compressed = buf.readUInt32LE(offset + 20);
    const uncompressed = buf.readUInt32LE(offset + 24);
    const nameBytes = buf.readUInt16LE(offset + 28);
    const extraBytes = buf.readUInt16LE(offset + 30);
    const commentBytes = buf.readUInt16LE(offset + 32);
    const diskStart = buf.readUInt16LE(offset + 34);
    const localHeaderOffset = buf.readUInt32LE(offset + 42);
    const extraOffset = offset + CENTRAL_BYTES + nameBytes;
    const next = extraOffset + extraBytes + commentBytes;
    const sizesFollowData = (flags & DESCRIPTOR_FLAG) !== 0;
    if (next > centralEnd || nameBytes === 0 || versionNeeded > (format === 'xlsx' ? 45 : 20)
        || (flags & ~ALLOWED_FLAGS) !== 0
        || (compressionMethod !== 0 && compressionMethod !== 8)
        // Tuning bits describe deflate, and nothing marks where a stored entry
        // of unknown length ends.
        || (compressionMethod === 0 && (flags & (0x0006 | DESCRIPTOR_FLAG)) !== 0)
        || diskStart !== 0 || compressed === 0xffffffff || uncompressed === 0xffffffff
        || localHeaderOffset === 0xffffffff
        || uncompressed > MAX_ZIP_ENTRY_BYTES
        || claimedTotalUncompressed + uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED
        || (compressed > 0 && uncompressed / compressed > MAX_ZIP_COMPRESSION_RATIO)
        || (compressed === 0 && uncompressed > 0)) {
      throw forReviewer(format, 'ZIP expansion exceeds parser budget');
    }

    if (localHeaderOffset + LOCAL_BYTES > centralOffset
        || buf.readUInt32LE(localHeaderOffset) !== LOCAL_SIG) {
      throw forReviewer(format, 'invalid ZIP local entry');
    }
    const localVersionNeeded = buf.readUInt16LE(localHeaderOffset + 4);
    const localFlags = buf.readUInt16LE(localHeaderOffset + 6);
    const localCompressionMethod = buf.readUInt16LE(localHeaderOffset + 8);
    const localCrc32 = buf.readUInt32LE(localHeaderOffset + 14);
    const localCompressed = buf.readUInt32LE(localHeaderOffset + 18);
    const localUncompressed = buf.readUInt32LE(localHeaderOffset + 22);
    const localNameBytes = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraBytes = buf.readUInt16LE(localHeaderOffset + 28);
    const localExtraOffset = localHeaderOffset + LOCAL_BYTES + localNameBytes;
    const dataOffset = localExtraOffset + localExtraBytes;
    const dataEnd = dataOffset + compressed;
    const centralName = buf.subarray(offset + CENTRAL_BYTES, extraOffset);
    const localName = buf.subarray(localHeaderOffset + LOCAL_BYTES, localExtraOffset);

    const localSizesAgree = localCrc32 === crc32 && localCompressed === compressed && localUncompressed === uncompressed;
    const localSizesLeftOpen = sizesFollowData && localCrc32 === 0 && localCompressed === 0 && localUncompressed === 0;
    if (dataOffset > centralOffset || dataEnd > centralOffset
        // Apache POI writes 45 here and 20 in the directory. No parser reads
        // sizes differently for it.
        || (localVersionNeeded !== versionNeeded && !(format === 'xlsx' && localVersionNeeded <= 45))
        || localFlags !== flags
        || localCompressionMethod !== compressionMethod
        || (!localSizesAgree && !localSizesLeftOpen)
        || !centralName.equals(localName)
        // ZIP64 sizes would override the ones checked here in some parsers.
        || hasZip64Field(buf.subarray(extraOffset, extraOffset + extraBytes))
        || hasZip64Field(buf.subarray(localExtraOffset, dataOffset))) {
      throw forReviewer(format, 'ambiguous ZIP entry metadata');
    }

    const descriptorBytes = sizesFollowData
      ? matchingDescriptorBytes(buf.subarray(dataEnd, centralOffset), crc32, compressed, uncompressed)
      : 0;
    if (descriptorBytes === null) {
      throw forReviewer(format, 'ZIP data descriptor does not match its directory entry');
    }

    claimedTotalUncompressed += uncompressed;
    names.push(centralName.toString('utf8'));
    parsedEntries.push({
      compressionMethod,
      compressedBytes: compressed,
      uncompressedBytes: uncompressed,
      localHeaderOffset,
      dataOffset,
      dataEnd,
      entryEnd: dataEnd + descriptorBytes,
    });
    offset = next;
  }
  if (offset !== centralEnd) throw forReviewer(format, 'invalid ZIP central directory');

  // Two central records must not alias or overlap the same local bytes. JSZip
  // follows offsets supplied by the central directory; accepting overlaps here
  // would make the bytes being verified ambiguous.
  const localOrder = [...parsedEntries].sort((a, b) => a.localHeaderOffset - b.localHeaderOffset);
  for (let i = 1; i < localOrder.length; i++) {
    if (localOrder[i].localHeaderOffset < localOrder[i - 1].entryEnd) {
      throw forReviewer(format, 'overlapping ZIP entries');
    }
  }

  let actualTotalUncompressed = 0;
  for (const entry of parsedEntries) {
    const compressedData = buf.subarray(entry.dataOffset, entry.dataEnd);
    let actualUncompressed: number;

    if (entry.compressionMethod === 0) {
      actualUncompressed = compressedData.length;
    } else {
      const aggregateRemaining = MAX_ZIP_TOTAL_UNCOMPRESSED - actualTotalUncompressed;
      const outputLimit = Math.max(1, Math.min(MAX_ZIP_ENTRY_BYTES, aggregateRemaining));
      let result: { buffer: Buffer; engine: { bytesWritten: number } };
      try {
        // `maxOutputLength` is enforced inside zlib, so a forged central-size
        // claim cannot make this verification allocate an unbounded result.
        result = inflateRawSync(compressedData, {
          info: true,
          maxOutputLength: outputLimit,
        }) as unknown as typeof result;
      } catch {
        throw forReviewer(format, 'deflate stream is invalid or exceeds the parser budget');
      }
      // `bytesWritten` is the number of compressed bytes actually consumed;
      // checking it rejects a valid stream followed by hidden trailing bytes.
      if (result.engine.bytesWritten !== entry.compressedBytes) {
        throw forReviewer(format, 'deflate stream length does not match its ZIP claim');
      }
      actualUncompressed = result.buffer.length;
    }

    if (actualUncompressed !== entry.uncompressedBytes
        || actualUncompressed > MAX_ZIP_ENTRY_BYTES
        || actualTotalUncompressed + actualUncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED
        || (entry.compressedBytes > 0
          && actualUncompressed / entry.compressedBytes > MAX_ZIP_COMPRESSION_RATIO)
        || (entry.compressedBytes === 0 && actualUncompressed > 0)) {
      throw forReviewer(format, 'actual ZIP expansion does not match its size claim or parser budget');
    }
    actualTotalUncompressed += actualUncompressed;
  }
  return names;
}

/**
 * How many bytes at the start of `after` are a data descriptor that repeats the
 * directory's values, or null. The signature in front is optional, and a writer
 * that asks for a version 45 reader makes each size 8 bytes instead of 4.
 */
function matchingDescriptorBytes(
  after: Buffer, crc32: number, compressed: number, uncompressed: number,
): number | null {
  const signature = after.length >= 4 && after.readUInt32LE(0) === 0x08074b50 ? 4 : 0;
  for (const sizeBytes of [8, 4]) {
    const expected = Buffer.alloc(4 + 2 * sizeBytes);
    expected.writeUInt32LE(crc32, 0);
    expected.writeUInt32LE(compressed, 4);
    expected.writeUInt32LE(uncompressed, 4 + sizeBytes);
    const end = signature + expected.length;
    if (after.subarray(signature, end).equals(expected)) return end;
  }
  return null;
}

/** Whether a ZIP extra area holds a ZIP64 field (tag 1), which carries sizes. */
function hasZip64Field(extra: Buffer): boolean {
  for (let at = 0; at + 4 <= extra.length; at += 4 + extra.readUInt16LE(at + 2)) {
    if (extra.readUInt16LE(at) === 0x0001) return true;
  }
  return false;
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/**
 * RFC-4180-ish delimited parser: handles quoted fields + embedded delims. Rows
 * without any text are left out as they come.
 */
function parseDelimited(format: string, text: string, delim: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  const endField = () => {
    if (row.length >= MAX_XLSX_COLS_PER_SHEET) {
      throw forReviewer(format, `a row holds more than ${MAX_XLSX_COLS_PER_SHEET} fields`);
    }
    row.push(field);
    field = '';
  };
  const endRow = () => {
    endField();
    if (row.some((cell) => cell.trim().length > 0)) {
      if (rows.length >= MAX_TEXT_ITEMS) throw tooManyItems(format);
      rows.push(row);
    }
    row = [];
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += c;
      }
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === delim) {
      endField();
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      endRow();
    } else {
      field += c;
    }
  }
  endRow();
  return rows;
}

function widestColumn(rows: string[][]): number {
  const widths: Record<string, number> = {};
  for (const r of rows) {
    r.forEach((cell, i) => {
      widths[i] = (widths[i] || 0) + (cell || '').length;
    });
  }
  let best = 0;
  let bestW = -1;
  for (const [i, w] of Object.entries(widths)) {
    if (w > bestW) {
      bestW = w;
      best = Number(i);
    }
  }
  return best;
}

function normalizeQuestion(q: RawQuestion, index: number): NormalizedQuestion {
  const text = String(q.text || '').replace(/\s+/g, ' ').trim();
  return {
    id: `q_${String(index + 1).padStart(3, '0')}`,
    text,
    section: String(q.section || '').trim(),
    requires_freeform: text.length > 40 || /describe|explain|how|why|detail/i.test(text),
    extraction_confidence: text.length >= 12 ? 0.95 : 0.7,
    locator: q.locator || null,
  };
}
