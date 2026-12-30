/**
 * EMILIA Protocol — CI receipt verifier.
 * @license Apache-2.0
 *
 * Offline-verifies an EP-RECEIPT-v1 Trust Receipt using @emilia-protocol/verify.
 * Reads config from env (set by action.yml): EP_RECEIPT (required),
 * EP_PUBLIC_KEY (optional), EP_KEYS_URL (fallback key source), EP_AUDIENCE
 * (optional: whom the receipt has to be for).
 *
 * Exit codes: 0 verified · 1 verification failed · 2 usage/config error.
 */

import { readFileSync } from 'node:fs';
import process from 'node:process';

const receiptPath = process.env.EP_RECEIPT;
const explicitKey = (process.env.EP_PUBLIC_KEY || '').trim();
const keysUrl = process.env.EP_KEYS_URL || 'https://www.emiliaprotocol.ai/.well-known/ep-keys.json';

/** @returns {never} */
function fail(code: number, msg: string): never {
  console.error(`::error::${msg}`);
  process.exit(code);
}

if (!receiptPath) fail(2, 'receipt input is required (path to an EP-RECEIPT-v1 JSON file).');

const audienceInput = (process.env.EP_AUDIENCE || '').trim();
const audiences = audienceInput.split(',').map((value) => value.trim()).filter(Boolean);
if (audienceInput && audiences.length === 0) fail(2, 'audience names nobody.');

const { verifyReceipt } = await import('@emilia-protocol/verify');

let receipt: any;
try {
  receipt = JSON.parse(readFileSync(receiptPath, 'utf8'));
} catch (e) {
  fail(2, `Cannot read receipt at ${receiptPath}: ${(e as Error).message}`);
}

type JsonObject = Record<string, unknown>;

/** What the key set says about one key: withdrawn, or retired at some date. */
interface KeyNote { withdrawn: boolean; retired: boolean; retiredAt: unknown }

const KEY = /^[A-Za-z0-9_-]{40,}$/;
const HARMLESS_STATUS = /^(active|current|valid|retired|rotated|superseded|historical|expired|inactive)$/i;
const isSet = (value: unknown): boolean => value !== undefined && value !== null;

// The same markers as @emilia-protocol/verify reads (docs/FEDERATION-REGISTRY.md
// section 1.2), checked here so that every `version` of the package honours them.
// A marker that is present but not understood counts as compromised.
function isWithdrawn(entry: JsonObject): boolean {
  return isSet(entry.compromised_at) || isSet(entry.revoked_at)
    || [entry.compromised, entry.revoked].some((flag) => isSet(flag) && flag !== false)
    || /compromis/i.test(String(entry.retire_reason ?? ''))
    || (isSet(entry.status) && !(typeof entry.status === 'string' && HARMLESS_STATUS.test(entry.status.trim())));
}

// Recursively collect base64url-looking strings — schema-agnostic so the action
// keeps working if the published key-set format changes — together with what the
// object around each one says about it.
function collectKeys(node: unknown, note: KeyNote, out: Map<string, KeyNote[]> = new Map()): Map<string, KeyNote[]> {
  if (typeof node === 'string') {
    if (KEY.test(node)) out.set(node, [...(out.get(node) ?? []), note]);
  } else if (Array.isArray(node)) {
    for (const v of node) collectKeys(v, note, out);
  } else if (node && typeof node === 'object') {
    const entry = node as JsonObject;
    const holdsKey = Object.values(entry).some((v) => typeof v === 'string' && KEY.test(v));
    const own = !holdsKey ? note : {
      withdrawn: isWithdrawn(entry),
      retired: note.retired || isSet(entry.retired_at),
      retiredAt: entry.retired_at,
    };
    for (const [name, v] of Object.entries(entry)) {
      collectKeys(v, name === 'historical_keys' ? { ...own, retired: true } : own, out);
    }
  }
  return out;
}

// RFC 3339 with an explicit offset; anything else is not a date to rely on.
function instant(value: unknown): number {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.test(value)
    ? Date.parse(value)
    : NaN;
}

// Why a key that matches the signature must still not be used, or null. One
// marker covers every copy of a key; a retired key verifies only receipts that
// were issued no later than its retirement.
function keyRefusal(notes: KeyNote[]): string | null {
  if (notes.some((note) => note.withdrawn)) {
    return 'operator_key_compromised: the key set marks the signing key as compromised or revoked';
  }
  const issuedAt = instant(receipt?.payload?.issued_at);
  return notes.some((note) => !note.retired || issuedAt <= instant(note.retiredAt))
    ? null
    : 'retired_key: the signing key is retired, and the receipt does not show an issued_at up to its retired_at';
}

const UNMARKED: KeyNote = { withdrawn: false, retired: false, retiredAt: undefined };
let candidates: Map<string, KeyNote[]> = new Map();
if (explicitKey) {
  candidates.set(explicitKey, [UNMARKED]);
} else {
  try {
    const res = await fetch(keysUrl);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    candidates = collectKeys(await res.json(), UNMARKED);
  } catch (e) {
    fail(2, `Could not fetch keys from ${keysUrl}: ${(e as Error).message}. Pass public-key explicitly.`);
  }
}
if (candidates.size === 0) fail(2, 'No public keys available to verify against.');

interface ReceiptVerificationResult {
  valid: boolean;
  checks: {
    version: boolean;
    signature: boolean;
    anchor: boolean | null;
  };
  error?: string;
}

let result: ReceiptVerificationResult | null = null;
for (const [key, notes] of candidates) {
  try {
    const r = verifyReceipt(receipt, key) as ReceiptVerificationResult;
    if (r && r.valid) {
      const refusal = keyRefusal(notes);
      result = refusal ? { ...r, valid: false, error: refusal } : r;
      break;
    }
    if (!result) result = r;
  } catch {
    // try the next candidate key
  }
}

// Authentic does not mean "for us". The hosted service signs for all its customers with
// one key and names the customer in the signed member `audience`.
if (result && result.valid) {
  const { payload } = receipt;
  const isNamed = Object.hasOwn(payload, 'audience');
  if (audiences.length > 0 && !audiences.includes(payload.audience)) {
    result = {
      ...result,
      valid: false,
      error: isNamed
        ? `audience_mismatch: the receipt is for ${JSON.stringify(payload.audience)}`
        : 'audience_missing: the receipt does not say for whom it is',
    };
  } else if (audiences.length === 0 && isNamed) {
    const named = JSON.stringify(payload.audience).replaceAll('%', '%25');
    console.log(`::notice::This receipt is for ${named}. Set the input "audience" to your own value to check that this is you.`);
  }
}

if (result && result.valid) {
  console.log('✅ EMILIA Trust Receipt verified.');
  console.log(JSON.stringify(result.checks ?? {}, null, 2));
  process.exit(0);
}
console.error('::error::❌ Trust Receipt verification FAILED.');
console.error(JSON.stringify(result ?? { valid: false }, null, 2));
process.exit(1);
