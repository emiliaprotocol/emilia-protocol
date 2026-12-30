/**
 * EMILIA Protocol — Structured Logger
 * @license Apache-2.0
 *
 * Thin structured JSON logger for production observability.
 * Outputs newline-delimited JSON in production/staging, human-readable
 * lines in development. Implements the same interface as pino/winston
 * so it can be swapped for a full-featured logger without callsite changes.
 *
 * ## Upgrading to pino (zero callsite changes required)
 *
 * When throughput or sampling requirements outgrow this implementation:
 *
 *   1. `npm install pino`
 *   2. Replace the body of this file with:
 *
 *      import pino from 'pino';
 *      export const logger = pino({
 *        level: getLoggerConfig().level,
 *        base: { service: 'emilia-protocol' },
 *        redact: ['req.headers.authorization', 'req.headers.cookie'],
 *      });
 *
 *   3. Done. All 103 callsites use `.error/.warn/.info/.debug/.child` —
 *      the same interface pino exposes — so no other files need changing.
 *
 * Usage:
 *   import { logger } from '../lib/logger.js';
 *   logger.error('Handshake verification failed', { handshake_id, error: err.message });
 *   logger.error('Commit issue error:', err); // logs its name, message, code, cause and stack
 *   logger.warn('Rate limit approaching', { entity_id, count });
 *   logger.info('Protocol write completed', { command_type, actor });
 *   logger.debug('Policy resolved', { policy_id, hash });
 *
 * Context binding (for correlation IDs across a request):
 *   const reqLogger = logger.child({ request_id: 'abc', actor: 'entity-1' });
 *   reqLogger.error('Write failed');
 *   // → { level: 'error', request_id: 'abc', actor: 'entity-1', msg: 'Write failed', ... }
 */

import * as env from './env.js';

type LoggerBootstrapConfig = {
  version: string;
  isDevelopment: boolean;
  isTest: boolean;
  level: string;
};
type LogLevel = 'error' | 'warn' | 'info' | 'debug';
type LogContext = Record<string, unknown>;

export interface Logger {
  error(msg: string, fields?: unknown): void;
  warn(msg: string, fields?: unknown): void;
  info(msg: string, fields?: unknown): void;
  debug(msg: string, fields?: unknown): void;
  child(childContext: LogContext): Logger;
}

const SERVICE = 'emilia-protocol';
// Some isolated tests mock env.js with only the accessor they need. The
// fallback keeps the logger test-compatible while production always uses the
// centralized accessor above.
let getLoggerConfig: (() => LoggerBootstrapConfig) | null;
try {
  // Vitest's strict module mock proxy throws for an omitted named export.
  getLoggerConfig = env.getLoggerConfig;
} catch {
  getLoggerConfig = null;
}
const loggerConfig: LoggerBootstrapConfig = typeof getLoggerConfig === 'function'
  ? getLoggerConfig()
  : { version: 'unknown', isDevelopment: true, isTest: true, level: 'info' };
const VERSION = loggerConfig.version;
const IS_DEV = loggerConfig.isDevelopment;
const IS_TEST = loggerConfig.isTest;

// In test mode, delegate directly to console.error/console.warn/console.log so
// test suites that spy on console.* methods (vi.spyOn(console, 'error')) continue
// to work without modification.
const PASSTHROUGH_TEST = IS_TEST;

/** ANSI color codes for development output. */
const COLORS = { error: '\x1b[31m', warn: '\x1b[33m', info: '\x1b[36m', debug: '\x1b[90m', reset: '\x1b[0m' };

const LEVELS: Record<LogLevel, number> = { error: 50, warn: 40, info: 30, debug: 20 };

const REDACTED = '[REDACTED]';
const TRUNCATED = '[TRUNCATED]';

// Keys whose VALUE must never reach a log sink, matched case-insensitively at
// any nesting depth. Defends against accidentally logging a headers object, an
// error carrying a token, or a credential-bearing field.
const SENSITIVE_KEY = /(authorization|cookie|secret|passw(or)?d|token|bearer|api[-_]?key|x-api-key|private[-_]?key)/i;

// Secrets quoted inside free text. Libraries write most error messages, so a
// caller cannot vouch for them: fetch quotes a header value it rejects, and URL
// errors quote the whole connection string. The shapes are the ones in
// packages/scan/src/authority/redact.ts plus the bearer tokens this app mints.
// That module's prose and entropy guesses are left out on purpose: they rewrite
// "privateKey is required" and blank UUIDs, receipt ids and stack paths.
// Only recognizable shapes are caught, so callers must still not interpolate
// secrets into `msg`. Every pattern has to stay linear on hostile input.
const TOKEN_SHAPES = [
  /ept?_(?:live|test|scim|arena|mobile)_[\w-]{12,}/, // minted by this app
  /eyJ[\w-]{10,}(?:\.[\w-]+)+/, // JWT
  /sk-[\w-]{20,}/, // OpenAI, Anthropic
  /[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/, /whsec_[A-Za-z0-9]{16,}/, // Stripe
  /gh[pousr]_[A-Za-z0-9]{20,}/, /github_pat_\w{20,}/, /glpat-[\w-]{16,}/, // GitHub, GitLab
  /(?:AKIA|ASIA)[0-9A-Z]{16}/, /AIza[\w-]{20,}/, // AWS, Google
  /xox[baprs]-[A-Za-z0-9-]{10,}/, /npm_[A-Za-z0-9]{30,}/, /sbp_[a-f0-9]{40,}/, // Slack, npm, Supabase
].map((shape) => shape.source).join('|');
const SECRET_TEXT: ReadonlyArray<readonly [RegExp, string]> = [
  [/-{5}BEGIN [A-Z ]*PRIVATE KEY-{5}[\s\S]*?(?:-{5}END [A-Z ]*PRIVATE KEY-{5}|$)/g, REDACTED],
  [/"[^"]*" is an invalid header value/g, `"${REDACTED}" is an invalid header value`],
  [/\b(postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|rediss|amqp|amqps):\/\/[^\s"'<>]+/gi, `$1://${REDACTED}`],
  [/(?<![a-z0-9+.-])([a-z][a-z0-9+.-]*:\/\/)[^\s/"'<>@]+@/gi, `$1${REDACTED}@`],
  [/\b(Bearer|Basic)\s+[^\s"',;<>]+/gi, `$1 ${REDACTED}`],
  // key=value and "key": "value", for the same keys as SENSITIVE_KEY. An
  // unquoted "token: expired" is prose, and "token.ts:12:3" is a stack frame.
  [new RegExp(`(?<key>${SENSITIVE_KEY.source}[\\w.-]{0,64}["']?\\s*(?:=(?![=>])\\s*|:\\s*(?=["'])))(?:"[^"]*"?|'[^']*'?|[^\\s"'&,;)}]+)`, 'gi'), `$<key>${REDACTED}`],
  [new RegExp(`(?<![\\w-])(?:${TOKEN_SHAPES})`, 'g'), REDACTED],
];
function redactText(text: string): string {
  return SECRET_TEXT.reduce((out, [pattern, replacement]) => out.replace(pattern, replacement), text);
}

function readField(source: object, key: string): unknown {
  try {
    return (source as Record<string, unknown>)[key];
  } catch {
    // A getter threw. The logger runs inside catch blocks, so it must not.
    return '[UNREADABLE]';
  }
}

function redactSensitive(value: unknown, depth = 0): unknown {
  if (typeof value === 'string') return redactText(value);
  // JSON.stringify throws on a bigint and drops a symbol.
  if (typeof value === 'bigint' || typeof value === 'symbol') return String(value);
  if (value === null || typeof value !== 'object') return value;
  // Never return the raw object here: it may be cyclic or hold sensitive keys.
  if (depth > 6) return TRUNCATED;
  if (isError(value)) return describeError(value);
  if (Array.isArray(value)) return value.map((v) => redactSensitive(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(value)) {
    out[k] = SENSITIVE_KEY.test(k) ? REDACTED : redactSensitive(readField(value, k), depth + 1);
  }
  return out;
}

const MAX_ERROR_LEVELS = 3; // the error, its cause, and the cause of that
const MAX_ERROR_TEXT = 500;
const MAX_STACK_FRAMES = 8;

function isError(value: object): boolean {
  // The tag check also accepts an error created in another realm.
  return value instanceof Error || Object.prototype.toString.call(value) === '[object Error]';
}

/**
 * Describe an error by named fields only. Object.entries() misses them (they are
 * non-enumerable or inherited), and whatever else an error carries stays out on
 * purpose: libraries attach request bodies, headers, URLs and token claims.
 */
function describeError(error: object, level = 1): Record<string, unknown> {
  const nested = (value: unknown): unknown => {
    if (value === null || typeof value !== 'object') return errorText(value);
    return level < MAX_ERROR_LEVELS ? describeError(value, level + 1) : TRUNCATED;
  };
  const out: Record<string, unknown> = {};
  for (const key of ['name', 'message', 'code', 'status']) {
    const value = readField(error, key);
    if (value !== undefined && (value === null || typeof value !== 'object')) out[key] = errorText(value);
  }
  // supabase-js reports an unreachable database as a plain object with an empty
  // code and the reason in `details`. Beside a real SQL code, `details` can
  // quote row values, and message and code already say what went wrong.
  const details = readField(error, 'details');
  if (!out.code && typeof details === 'string' && !isError(error)) out.details = errorText(details);

  const cause = readField(error, 'cause');
  if (cause !== undefined) out.cause = nested(cause);
  const errors = readField(error, 'errors');
  if (Array.isArray(errors)) out.errors = errors.map(nested);
  const stack = stackFrames(error);
  if (stack) out.stack = stack;
  return out;
}

function errorText(value: unknown): unknown {
  // Redact before cutting: half a secret no longer matches its pattern.
  const safe = redactSensitive(value);
  return typeof safe === 'string' && safe.length > MAX_ERROR_TEXT ? safe.slice(0, MAX_ERROR_TEXT) + TRUNCATED : safe;
}

/** The first frames of a stack, without the uncut message V8 puts before them. */
function stackFrames(error: object): string {
  const stack = readField(error, 'stack');
  if (typeof stack !== 'string') return '';
  const message = readField(error, 'message');
  const frames = (typeof message === 'string' ? stack.replace(message, '') : stack)
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.startsWith('at '));
  return redactText(frames.slice(0, MAX_STACK_FRAMES).join('\n'));
}

/**
 * Emit a single structured log line.
 *
 * @param {'error'|'warn'|'info'|'debug'} level
 * @param {object} context  - Bound context fields from logger.child()
 * @param {string} msg      - Human-readable message
 * @param {object} [fields] - Additional structured fields, or the error that was thrown
 */
function emit(level: LogLevel, context: LogContext, msg: string, fields?: unknown): void {
  const safeFields = redactSensitive(fields);
  const fieldsObject: Record<string, unknown> = safeFields === undefined
    ? {}
    : (safeFields !== null && typeof safeFields === 'object' && !Array.isArray(safeFields)
      ? (safeFields as Record<string, unknown>)
      : { detail: safeFields });

  // In test mode, delegate directly to console.* so vi.spyOn(console, 'error') works.
  if (PASSTHROUGH_TEST) {
    const sink = level === 'error' ? console.error
               : level === 'warn'  ? console.warn
               : console.log;
    const extra = safeFields === undefined ? [] : [safeFields];
    sink(msg, ...extra);
    return;
  }

  const safeContext = redactSensitive(context) as LogContext;
  const entry = {
    level,
    levelNum: LEVELS[level],
    time: new Date().toISOString(),
    service: SERVICE,
    version: VERSION,
    ...safeContext,
    msg: redactSensitive(msg),
    ...fieldsObject,
  };

  if (IS_DEV) {
    // Human-readable format for local development.
    const color  = COLORS[level] ?? '';
    const reset  = COLORS.reset;
    const prefix = `${color}[${level.toUpperCase()}]${reset}`;
    const extra  = Object.keys({ ...safeContext, ...fieldsObject }).length > 0
      ? `\n${JSON.stringify({ ...safeContext, ...fieldsObject }, null, 2)}`
      : '';
    const sink = level === 'error' || level === 'warn' ? console.error : console.log;
    sink(`${entry.time} ${prefix} ${entry.msg}${extra}`);
    return;
  }

  // Production: newline-delimited JSON for log aggregators (Datadog, CloudWatch, Loki).
  // console.* is available in both Node and the Edge runtime. It also keeps
  // the structured line format without importing Node-only stdout/stderr APIs
  // into handlers that Next may bundle for Edge.
  const sink = level === 'error' || level === 'warn' ? console.error : console.log;
  sink(JSON.stringify(entry));
}

/**
 * Create a logger instance (optionally with bound context).
 *
 * @param {object} [context] - Fields merged into every log entry from this logger.
 * @returns Logger instance with .error/.warn/.info/.debug/.child
 */
function createLogger(context: LogContext = {}): Logger {
  return {
    error(msg: string, fields?: unknown)  { emit('error', context, msg, fields); },
    warn(msg: string, fields?: unknown)   { emit('warn',  context, msg, fields); },
    info(msg: string, fields?: unknown)   { emit('info',  context, msg, fields); },
    debug(msg: string, fields?: unknown)  { emit('debug', context, msg, fields); },

    /**
     * Create a child logger with additional bound context.
     * Child context is merged with parent context; child fields take precedence.
     *
     * @param {object} childContext
     * @returns Child logger instance
     */
    child(childContext: LogContext): Logger {
      return createLogger({ ...context, ...childContext });
    },
  };
}

export const logger: Logger = createLogger();
