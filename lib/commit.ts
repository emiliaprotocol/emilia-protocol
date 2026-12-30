/**
 * EMILIA Protocol — EP Commit (Signed Pre-Action Authorization)
 *
 * An EP Commit is a signed authorization token proving that a machine action
 * was evaluated under policy BEFORE the action proceeded. It is the pre-action
 * counterpart to a receipt (post-action record).
 *
 * Decision vocabulary: allow / review / deny (canonical EP vocabulary)
 * Action types: install / connect / delegate / transact
 * Signature algorithm: Ed25519 (fast, small, no patents)
 *
 * EP does not hold or settle monetary value.
 * EP proves evaluation happened, not money movement.
 *
 * State machine:
 *   active → fulfilled   (action completed successfully)
 *   active → revoked     (policy change, abuse discovered, manual revocation)
 *   active → expired     (automatic when current_time > expires_at)
 *   fulfilled/revoked/expired → no further transitions (terminal)
 *
 * A fulfilled commit's RECEIPT can be disputed, but the commit status itself
 * stays fulfilled.
 *
 * @license Apache-2.0
 */

import crypto from 'crypto';
import { getServiceClient } from '@/lib/supabase';
import { canonicalEvaluate } from '@/lib/canonical-evaluator';
import { verifyDelegation } from '@/lib/delegation';
import { delegationLimitRefusal } from '@/lib/delegation-limit';
import {
  DEFAULT_SIGNING_KEY_ID,
  getCommitSigningConfig,
  getKeyCustodyConfig,
  signingKeyIdConflict,
} from '@/lib/env';
import { resolveIssuerSigner, isHybridCustodySigner } from '@/lib/key-custody';
import type { CustodySigner as KeyCustodySigner, HybridCustodySigner } from '@/lib/key-custody';
import { createCommitHybridProof, verifyCommitHybridProof } from '@/lib/commit-hybrid';
import { getFipsPosture, checkOperationPolicy } from '@emilia-protocol/verify/fips-mode';
import type { FipsPosture } from '@emilia-protocol/verify/fips-mode';
import type {
  CommitHybridProof,
  CommitHybridVerificationKeys,
  CommitHybridVerifyResult,
} from '@/lib/commit-hybrid';
import { ProtocolWriteError } from '@/lib/errors';
import { logger } from './logger.js';
import { deepSortKeys } from './handshake/binding.js';

// ── Constants ────────────────────────────────────────────────────────────────

const COMMIT_PREFIX = 'epc_';
const VALID_ACTIONS = new Set(['install', 'connect', 'delegate', 'transact']);
const VALID_DECISIONS = new Set(['allow', 'review', 'deny']);
const TERMINAL_STATUSES = new Set(['fulfilled', 'revoked', 'expired']);

/** Default expiry: 10 minutes (configurable via options) */
const DEFAULT_EXPIRY_MS = 10 * 60 * 1000;

// ── Nonce replay protection ──────────────────────────────────────────────────
//
// PRIMARY protection: The DB `commits` table has a UNIQUE constraint on the
// `nonce` column. Any attempt to insert a duplicate nonce will be rejected by
// Postgres (error code 23505). This is durable across restarts and instances.
//
// SECONDARY (hot-path optimization only): The in-memory Set below caches
// recently used nonces so we can reject obvious replays without a DB round-trip.
// This set is NOT durable — it evaporates on process restart. It is purely a
// performance optimization and MUST NOT be relied upon for security.
//
// To prevent unbounded memory growth, the set is capped at MAX_NONCE_CACHE_SIZE.
// When the cap is reached, the oldest entries are evicted (FIFO via insertion
// order, which ES2015+ Set preserves).
// ─────────────────────────────────────────────────────────────────────────────

const MAX_NONCE_CACHE_SIZE = 10_000;
const _usedNonces: Set<string> = new Set();

/**
 * Add a nonce to the in-memory cache with FIFO eviction.
 *
 * FIFO is deliberate. A nonce is single-use, so a second lookup is a replay;
 * promoting it on access would retain attacker-replayed values and evict newer
 * legitimate values. The database uniqueness constraint remains the durable
 * replay authority. This cache only avoids a database round trip.
 */
function _trackNonce(nonce: string): void {
  _usedNonces.add(nonce);
  if (_usedNonces.size > MAX_NONCE_CACHE_SIZE) {
    // Evict oldest entries (Set iteration order = insertion order)
    let excess = _usedNonces.size - MAX_NONCE_CACHE_SIZE;
    for (const old of _usedNonces) {
      if (excess <= 0) break;
      _usedNonces.delete(old);
      excess--;
    }
  }
}

// ── Ed25519 Key Management ──────────────────────────────────────────────────

/**
 * DER prefix for Ed25519 PKCS#8 private key (RFC 8410).
 */
const ED25519_PKCS8_DER_PREFIX = Buffer.from(
  '302e020100300506032b657004220420',
  'hex'
);

/**
 * DER prefix for Ed25519 SPKI public key.
 */
const ED25519_SPKI_DER_PREFIX = Buffer.from(
  '302a300506032b6570032100',
  'hex'
);

// ── Trusted Key Registry ────────────────────────────────────────────────────
//
// Maps kid → base64 public key. Populated from:
// 1. The server's own signing key (derived from EP_COMMIT_SIGNING_KEY), under
//    its label EP_COMMIT_SIGNING_KEY_ID
// 2. Additional trusted keys from EP_COMMIT_SIGNING_KEYS env var (for rotation)
//
// Verification looks up the commit's `kid` in this registry. If the kid is
// unknown, verification fails — the commit.public_key field is NEVER used
// as the verification authority (it is metadata only).
// ─────────────────────────────────────────────────────────────────────────────

/** kid → base64 public key */
const _trustedKeyRegistry: Map<string, string> = new Map();

/**
 * Register a trusted public key for a given kid.
 * @param kid - Key identifier
 * @param publicKeyBase64 - Base64-encoded 32-byte Ed25519 public key
 */
function registerTrustedKey(kid: string, publicKeyBase64: string): void {
  _trustedKeyRegistry.set(kid, publicKeyBase64);
}

/**
 * Look up a trusted public key by kid.
 * @returns Base64 public key or undefined if not found
 */
function getTrustedKey(kid: string): string | undefined {
  return _trustedKeyRegistry.get(kid);
}

/**
 * Get all registered trusted keys (for the /api/commit/keys endpoint).
 */
function getAllTrustedKeys(): Array<{ kid: string; publicKeyBase64: string }> {
  return Array.from(_trustedKeyRegistry.entries()).map(([kid, publicKeyBase64]) => ({
    kid,
    publicKeyBase64,
  }));
}

export interface CommitSigningKeypair {
  /** Label of this key; every commit it signs carries it as `kid`. */
  kid: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyBase64: string;
  /** Why this key must not sign, or null. Verification goes on either way. */
  refusal: string | null;
}

/**
 * Get or generate the Ed25519 signing keypair.
 *
 * Reads config via getCommitSigningConfig() (lib/env.js) — all env access
 * goes through the centralized env module.
 *
 * SECURITY: In production (NODE_ENV=production), EP_COMMIT_SIGNING_KEY is
 * REQUIRED. Its absence is a fatal error — ephemeral keys must never be
 * used in production because they cannot be verified after process restart
 * and provide no trust anchor.
 *
 * In dev/test, an ephemeral keypair is generated if EP_COMMIT_SIGNING_KEY
 * is absent, with a console warning.
 *
 * When EP_COMMIT_SIGNING_KEYS lists another key under this key's label, the
 * listed key stays registered, so commits it signed still verify, and this key
 * signs nothing: a commit it signed could never be verified.
 */
function getSigningKeypair(): CommitSigningKeypair {
  const config = getCommitSigningConfig();
  const kid = config.signingKeyId;

  if (config.signingKey) {
    const seed = Buffer.from(config.signingKey, 'base64');
    if (seed.length !== 32) {
      throw new Error('EP_COMMIT_SIGNING_KEY must be a base64-encoded 32-byte Ed25519 seed');
    }
    const pkcs8Der = Buffer.concat([ED25519_PKCS8_DER_PREFIX, seed]);
    const privateKey = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
    const publicKey = crypto.createPublicKey(privateKey as any);
    const pubRaw = publicKey.export({ type: 'spki', format: 'der' }).subarray(12); // strip SPKI header
    const publicKeyBase64 = pubRaw.toString('base64');

    // Register the primary signing key in the trusted registry
    registerTrustedKey(kid, publicKeyBase64);

    // Register any additional rotated keys from EP_COMMIT_SIGNING_KEYS
    if (config.trustedKeys) {
      for (const [trustedKid, pubKey] of Object.entries(config.trustedKeys)) {
        registerTrustedKey(trustedKid, pubKey);
      }
    }

    return { kid, privateKey, publicKey, publicKeyBase64, refusal: signingKeyIdConflict(config, publicKeyBase64) };
  }

  // ── No signing key configured ──

  if (config.isProduction) {
    throw new Error(
      'FATAL: EP_COMMIT_SIGNING_KEY is required in production. ' +
      'Ephemeral signing keys are not allowed in production because they ' +
      'provide no trust anchor and cannot be verified after process restart. ' +
      'Generate a key with: node -e "logger.info(require(\'crypto\').randomBytes(32).toString(\'base64\'))"'
    );
  }

  // Ephemeral keypair for dev/test only
  logger.warn(
    '[EP Commit] WARNING: No EP_COMMIT_SIGNING_KEY set — using ephemeral keypair. ' +
    'This is acceptable for dev/test but must NOT be used in production.'
  );
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pubRaw = publicKey.export({ type: 'spki', format: 'der' }).subarray(12);
  const publicKeyBase64 = pubRaw.toString('base64');

  // Register ephemeral key in registry so verification works in dev/test
  registerTrustedKey(kid, publicKeyBase64);

  // Register any additional rotated keys from EP_COMMIT_SIGNING_KEYS
  if (config.trustedKeys) {
    for (const [trustedKid, pubKey] of Object.entries(config.trustedKeys)) {
      registerTrustedKey(trustedKid, pubKey);
    }
  }

  return { kid, privateKey, publicKey, publicKeyBase64, refusal: signingKeyIdConflict(config, publicKeyBase64) };
}

// Cache the keypair for the process lifetime
let _cachedKeypair: CommitSigningKeypair | null = null;
function ensureKeypair(): CommitSigningKeypair {
  if (!_cachedKeypair) {
    _cachedKeypair = getSigningKeypair();
  }
  return _cachedKeypair;
}

/** The keypair, for signing. Throws when its label already names another key. */
function requireSigner(): CommitSigningKeypair {
  const keypair = ensureKeypair();
  if (keypair.refusal) throw new Error(`Commit signing refused: ${keypair.refusal}`);
  return keypair;
}

// ── Helpers ─────────────────────────────────────────────────────────────────

function newCommitId(): string {
  return `${COMMIT_PREFIX}${crypto.randomUUID().replace(/-/g, '')}`;
}

/** Whether a value has the form of the ids that newCommitId() makes. */
export function isCommitId(value: unknown): value is string {
  return typeof value === 'string' && /^epc_[0-9a-f]{32}$/.test(value);
}

function newNonce(): string {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Normalize an instant (Date | ISO string | ms number) to canonical RFC3339
 * millisecond UTC ("...Z"). Sign side passes Date objects; verify side reads the
 * value back from a Postgres timestamptz column, which PostgREST serializes as
 * "...+00:00". Without this, the two sides canonicalize to different bytes and a
 * legitimately signed commit fails verification. new Date(x).toISOString() maps
 * every parseable form to the same "Z" string.
 */
function normalizeInstant(value: unknown): unknown {
  if (value == null) return value;
  const d = value instanceof Date ? value : new Date(value as string | number);
  if (Number.isNaN(d.getTime())) return value; // leave unparseable input to fail elsewhere
  return d.toISOString();
}

/**
 * Recursively sort object keys so nested objects (scope, context) canonicalize
 * identically whether they came straight from JS (insertion order) or were read
 * back from a Postgres jsonb column (which reorders keys). Top-level-only sorting
 * left nested jsonb reordering to diverge the signed bytes on the verify side.
 */
/**
 * Build the canonical JSON payload for signing.
 * Keys are sorted alphabetically at every level for deterministic serialization
 * that survives a Postgres jsonb/timestamptz round-trip.
 */
function buildCanonicalPayload(fields: unknown): string {
  return JSON.stringify(deepSortKeys(fields));
}

/**
 * Sign a payload with Ed25519.
 */
function signPayload(payload: string): { signature: string; publicKeyBase64: string } {
  const { privateKey, publicKeyBase64 } = requireSigner();
  const sig = crypto.sign(null, Buffer.from(payload, 'utf8'), privateKey);
  return { signature: sig.toString('base64'), publicKeyBase64 };
}

/**
 * Verify an Ed25519 signature.
 * @param payload - The canonical JSON string
 * @param signatureBase64 - Base64-encoded signature
 * @param publicKeyBase64 - Base64-encoded 32-byte public key
 */
function verifySignature(payload: string, signatureBase64: string, publicKeyBase64: string): boolean {
  try {
    const pubRaw = Buffer.from(publicKeyBase64, 'base64');
    if (pubRaw.length !== 32) return false;
    const spkiDer = Buffer.concat([ED25519_SPKI_DER_PREFIX, pubRaw]);
    const keyObject = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    const sigBuffer = Buffer.from(signatureBase64, 'base64');
    return crypto.verify(null, Buffer.from(payload, 'utf8'), keyObject, sigBuffer);
  } catch {
    return false;
  }
}

/**
 * OPT-IN FIPS operation-policy consult (EP-FIPS-MODE-v1,
 * packages/verify/src/fips-mode.ts), run before a signing effect commits.
 *
 * CONFIG SURFACE: the existing EP_FIPS_REQUIRED flag (getKeyCustodyConfig().
 * fipsRequired). With EP_FIPS_REQUIRED unset or false this function is a
 * no-op: it does not call getFipsPosture() or checkOperationPolicy() at
 * all, so an unconfigured deployment's signing path is byte-identical to
 * the one that existed before this consult was wired in.
 *
 * With EP_FIPS_REQUIRED=true, it reads the process's live FIPS posture and
 * consults checkOperationPolicy() for the algorithm about to sign. A denial
 * refuses BEFORE the provider-side signing call, never after: this function
 * is always called ahead of the signer.sign()/signSet() it is guarding.
 *
 * `permitted:true` here is a statement about this process's declared and
 * probed posture, never a FIPS validation or compliance claim; see
 * docs/deployment/FIPS-MODE.md.
 *
 * `posture` is an injection point for tests; production callers omit it and
 * get the live process posture.
 */
function consultFipsIssuancePolicy(
  alg: string,
  custodyConfig: { fipsRequired: boolean } | null | undefined,
  posture?: FipsPosture,
): void {
  if (!custodyConfig || !custodyConfig.fipsRequired) return;
  const resolvedPosture = posture ?? getFipsPosture();
  const policy = checkOperationPolicy(alg, resolvedPosture);
  if (!policy.permitted) {
    throw new ProtocolWriteError(
      `commit signing refused: fips_policy_denied (${alg}: ${policy.reason})`,
      {
        status: 403,
        code: 'fips_policy_denied',
        cause: { alg, reason: policy.reason, fips_status: policy.fips_status },
      },
    );
  }
}

/**
 * Get a Supabase service client, failing closed if unavailable.
 *
 * Trust-bearing: commits are signed pre-action authorizations. Issuing,
 * verifying, or revoking a commit without DB access is a security violation —
 * the authorization cannot be verified, revoked, or audited.
 */
function requireServiceClient(): ReturnType<typeof getServiceClient> {
  try {
    return getServiceClient();
  } catch (e: any) {
    throw new ProtocolWriteError(
      `Database unavailable — cannot perform trust-bearing commit operation: ${e.message}`,
      { status: 503, code: 'DB_UNAVAILABLE', cause: e }
    );
  }
}

/**
 * Whether a signing key label was revoked (T6). A lookup failure is
 * indistinguishable from a hidden compromised key, so it fails closed.
 */
async function isKidRevoked(supabase: ReturnType<typeof getServiceClient>, kid: string): Promise<boolean> {
  const { data, error } = await supabase
    .from('revoked_commit_keys')
    .select('kid')
    .eq('kid', kid)
    .maybeSingle();
  if (error) {
    throw new ProtocolWriteError(
      `Commit signing-key revocation check failed: ${error.message}`,
      { status: 503, code: 'COMMIT_KEY_REVOCATION_CHECK_FAILED', cause: error as any }
    );
  }
  return Boolean(data);
}

// ── Lightweight error class ─────────────────────────────────────────────────

export class CommitError extends Error {
  status: number;
  code: string;

  constructor(message: string, status = 500, code = 'COMMIT_ERROR') {
    super(message);
    this.name = 'CommitError';
    this.status = status;
    this.code = code;
  }
}

// ── Core API ────────────────────────────────────────────────────────────────

export interface IssueCommitParams {
  /** Entity being evaluated */
  entity_id: string;
  /** Human/org principal */
  principal_id?: string | null;
  /** Other side of interaction */
  counterparty_entity_id?: string | null;
  /** If acting under delegation */
  delegation_id?: string | null;
  /** install | connect | delegate | transact */
  action_type: string;
  /** Action scope details */
  scope?: Record<string, unknown> | null;
  /** The value the commit covers, in US dollars, signed into it. Under a
   * delegation with a value limit it is required and may not be higher
   * (lib/delegation-limit.ts). Policy evaluation does not read it. */
  max_value_usd?: number | null;
  /** Context for trust evaluation */
  context?: Record<string, unknown> | null;
  /** Policy name or custom policy object */
  policy?: string | Record<string, unknown> | null;
  /** Custom expiry in milliseconds (default: 10 min) */
  expiry_ms?: number;
}

/** A signed EP Commit record, as stored in and read back from the `commits` table. */
export interface CommitRecord {
  commit_id: string;
  entity_id: string;
  kid: string;
  principal_id: string | null;
  counterparty_entity_id: string | null;
  delegation_id: string | null;
  action_type: string;
  decision: string;
  scope: Record<string, unknown> | null;
  max_value_usd: number | null;
  context: Record<string, unknown> | null;
  policy_snapshot: unknown;
  nonce: string;
  signature: string;
  public_key: string;
  expires_at: string;
  status: string;
  evaluation_result: {
    score: unknown;
    confidence: unknown;
    profile: unknown;
    anomaly: unknown;
  };
  created_at: string;
  receipt_id?: string | null;
  [key: string]: unknown;
}

/** The custody-boundary signer returned by lib/key-custody.js's resolveIssuerSigner(). */
interface CustodySigner {
  keyId: string;
  sign(data: Buffer): Promise<string>;
  publicKeySpkiB64u: string | (() => string | Promise<string>);
}

/**
 * Issue a new EP Commit: evaluate policy, sign, and store.
 *
 * @param recordEvent - Records the issue. Called before the commit is stored, so
 *   that no commit exists without its event (docs/architecture/EVENT_MODEL.md).
 *   If it fails, no commit is stored.
 * @returns The signed commit object
 */
export async function issueCommit({
  entity_id,
  principal_id = null,
  counterparty_entity_id = null,
  delegation_id = null,
  action_type,
  scope = null,
  max_value_usd = null,
  context = null,
  policy = null,
  expiry_ms = DEFAULT_EXPIRY_MS,
}: IssueCommitParams, recordEvent?: (commit_id: string) => Promise<void>): Promise<CommitRecord> {
  // ── Validate inputs ──
  if (!entity_id) {
    throw new CommitError('entity_id is required', 400, 'VALIDATION_ERROR');
  }
  if (!action_type || !VALID_ACTIONS.has(action_type)) {
    throw new CommitError(
      `action_type must be one of: ${[...VALID_ACTIONS].join(', ')}`,
      400, 'VALIDATION_ERROR'
    );
  }

  // Clamp expiry to 5-15 minute range
  const clampedExpiry = Math.max(5 * 60_000, Math.min(15 * 60_000, expiry_ms));

  // ── Delegation verification (if provided) ──
  if (delegation_id) {
    const delegationResult = await verifyDelegation(delegation_id, action_type);
    if (!delegationResult.valid) {
      throw new CommitError(
        `Delegation invalid: ${delegationResult.reason}`,
        403, 'DELEGATION_INVALID'
      );
    }
    if (delegationResult.action_permitted === false) {
      throw new CommitError(
        `Action "${action_type}" not permitted by delegation: ${delegationResult.reason}`,
        403, 'DELEGATION_SCOPE_DENIED'
      );
    }
    const overLimit = delegationLimitRefusal(delegationResult, max_value_usd);
    if (overLimit) {
      throw new CommitError(overLimit, 403, 'DELEGATION_LIMIT_EXCEEDED');
    }
  }

  // ── Policy evaluation via canonical evaluator ──
  const evaluation = await canonicalEvaluate(entity_id, {
    context,
    policy,
    includeDisputes: true,
    includeEstablishment: false,
  } as any);

  if (evaluation.error) {
    throw new CommitError(
      `Entity evaluation failed: ${evaluation.error}`,
      evaluation.status || 400, 'EVALUATION_FAILED'
    );
  }

  // ── Determine trust decision ──
  let decision: string;
  if (evaluation.policyResult) {
    decision = evaluation.policyResult.pass ? 'allow' : 'deny';
    // If deny but has only warnings (no hard failures), downgrade to review
    if (!evaluation.policyResult.pass
        && evaluation.policyResult.failures?.length === 0
        && evaluation.policyResult.warnings?.length > 0) {
      decision = 'review';
    }
  } else {
    // Trust-critical commits require explicit policy evaluation.
    // No raw score fallback — scores may be on different scales (0-1 vs 0-100)
    // and bypassing policy review is a security risk. Default to 'review'.
    decision = 'review';
  }

  // ── Build commit ──
  const commit_id = newCommitId();
  const nonce = newNonce();
  const now = new Date();
  const expires_at = new Date(now.getTime() + clampedExpiry);

  // Resolve the signer through the custody boundary. KMS/HSM mode returns a
  // registered custody signer (and fails closed if none is registered);
  // local-dev/env returns null → the built-in env-key signer below. The kid is
  // part of the signed payload, so it must reflect the actual signing key.
  let custodySigner: CustodySigner | null = null;
  try {
    const custodyConfig = typeof getKeyCustodyConfig === 'function' ? getKeyCustodyConfig() : null;
    if (custodyConfig) custodySigner = resolveIssuerSigner(custodyConfig) as CustodySigner | null;
  } catch (e: any) {
    // A genuine custody MISCONFIG (kms/hsm mode without a registered signer or a
    // key id) must fail closed — surface it as the issuance error type. Anything
    // else (e.g. config unavailable under a partial test mock) falls back to the
    // built-in env-key signer below.
    if (['custody_signer_not_registered', 'missing_custody_key_id', 'unknown_key_custody_mode'].includes(e.code)) {
      throw new ProtocolWriteError(`commit signing custody error: ${e.message}`, 500 as any);
    }
    custodySigner = null;
  }
  const kid = custodySigner ? custodySigner.keyId : requireSigner().kid;

  // verifyCommit refuses every commit under a revoked label, so issuing one
  // would hand out an authorization from a key that was withdrawn.
  if (await isKidRevoked(requireServiceClient(), kid)) {
    throw new ProtocolWriteError(
      `Commit signing refused: the key label "${kid}" is revoked. A new key needs a new label.`,
      { status: 503, code: 'COMMIT_SIGNING_KEY_REVOKED' }
    );
  }

  const canonicalFields = {
    commit_id,
    entity_id,
    kid,
    principal_id,
    counterparty_entity_id,
    delegation_id,
    action_type,
    decision,
    scope,
    max_value_usd,
    context,
    nonce,
    expires_at: normalizeInstant(expires_at),
    created_at: normalizeInstant(now),
  };

  const canonicalPayload = buildCanonicalPayload(canonicalFields);

  // OPT-IN FIPS operation-policy consult, BEFORE any provider-side signing
  // effect. No-op unless EP_FIPS_REQUIRED=true; see consultFipsIssuancePolicy.
  consultFipsIssuancePolicy('Ed25519', getKeyCustodyConfig());

  let signature: string;
  let publicKeyBase64: string;
  if (custodySigner) {
    // Sign through KMS/HSM. Bridge formats to the commit registry's convention:
    // base64 raw signature + base64 raw 32-byte public key (registered by kid so
    // verifyCommit resolves it).
    const sigB64u = await custodySigner.sign(Buffer.from(canonicalPayload, 'utf8'));
    signature = Buffer.from(sigB64u, 'base64url').toString('base64');
    const spkiB64u = typeof custodySigner.publicKeySpkiB64u === 'function'
      ? await custodySigner.publicKeySpkiB64u()
      : custodySigner.publicKeySpkiB64u;
    if (!spkiB64u) {
      throw new ProtocolWriteError('custody signer did not expose a public key (getPublicKey required to register the verification key)', 500 as any);
    }
    const rawPub = Buffer.from(spkiB64u, 'base64url');
    publicKeyBase64 = (rawPub.length === 32 ? rawPub : rawPub.subarray(rawPub.length - 32)).toString('base64');
    registerTrustedKey(kid, publicKeyBase64);
  } else {
    ({ signature, publicKeyBase64 } = signPayload(canonicalPayload));
  }

  // --- OPT-IN hybrid proof (EP-COMMIT-HYBRID-v1) ---------------------------
  // Runs ONLY when the resolved custody signer is a dual-signer (see
  // createHybridCustodySigner in lib/key-custody.js). With no hybrid signer
  // configured this block does not execute at all, the stored record below is
  // byte-identical to the v1 path, and the flat `signature` above is the same
  // Ed25519 signature over the same canonical payload it has always been.
  //
  // The proof is DETACHED: it is returned to the issuer as `hybrid_proof` and
  // is deliberately NOT part of the row written to `commits`, so this profile
  // needs no column, no migration, and no change to the DB contract.
  let hybridProof: CommitHybridProof | null = null;
  if (custodySigner && isHybridCustodySigner(custodySigner as unknown as KeyCustodySigner)) {
    try {
      hybridProof = await createCommitHybridProof({
        commit_id,
        payload: canonicalFields,
        signer: custodySigner as unknown as HybridCustodySigner,
      });
    } catch (e: any) {
      // A configured hybrid signer that cannot produce its PQ leg must fail
      // closed. Emitting a commit labelled hybrid while carrying one leg is
      // precisely the downgrade this profile exists to prevent.
      throw new ProtocolWriteError(`commit hybrid signing failed: ${e.message}`, 500 as any);
    }
  }

  const commitRecord = {
    commit_id,
    entity_id,
    kid,
    principal_id,
    counterparty_entity_id,
    delegation_id,
    action_type,
    decision,
    scope,
    max_value_usd,
    context,
    policy_snapshot: evaluation.policyResult || null,
    nonce,
    signature,
    public_key: publicKeyBase64,
    expires_at: expires_at.toISOString(),
    status: 'active',
    evaluation_result: {
      score: evaluation.score,
      confidence: evaluation.confidence,
      profile: evaluation.profile,
      anomaly: evaluation.anomaly,
    },
    created_at: now.toISOString(),
  };

  // ── Store in DB — trust-bearing, MUST fail closed ──
  // A commit that exists only in memory cannot be verified, revoked, or audited.
  const supabase = requireServiceClient();
  await recordEvent?.(commit_id);
  const { error } = await supabase
    .from('commits')
    .insert(commitRecord);

  if (error) {
    throw new ProtocolWriteError(
      `Failed to store commit: ${error.message}`,
      { status: 500, code: 'COMMIT_STORAGE_FAILED', cause: error as any }
    );
  }

  // Track nonce in the in-memory hot-path cache (optimization only;
  // DB UNIQUE constraint is the primary replay protection).
  _trackNonce(nonce);

  // Default path returns the SAME object that was stored, unchanged. Only a
  // hybrid deployment sees the additional detached proof.
  return hybridProof ? { ...commitRecord, hybrid_proof: hybridProof } : commitRecord;
}

/**
 * A relying party's OPT-IN pin on the hybrid (EP-COMMIT-HYBRID-v1) leg.
 *
 * Requiring the post-quantum leg is a relying-party decision, the same shape
 * as pinning a revoker key in the revocation profile: the commit ROW stays a
 * valid v1 artifact, so a verifier that never asks for the proof gets a v1
 * verdict. This is the pin that asks.
 */
export interface VerifyCommitHybridPin {
  /** Refuse the commit outright when no hybrid proof is presented. */
  required?: boolean;
  /** The presented EP-COMMIT-HYBRID-v1 proof, as returned by issueCommit. */
  proof?: unknown;
  /** Both public halves, pinned out of band. */
  keys?: CommitHybridVerificationKeys | null;
}

export interface VerifyCommitOptions {
  hybrid?: VerifyCommitHybridPin;
}

export interface VerifyCommitResult {
  valid: boolean;
  status: string;
  decision?: string;
  expires_at?: string;
  reasons: string[];
  /** Present only when a hybrid pin was supplied. */
  hybrid?: CommitHybridVerifyResult | null;
}

/**
 * Verify an EP Commit: check signature, status, expiry, and replay.
 *
 * SECURITY: Signature is verified against the TRUSTED KEY REGISTRY (keyed by
 * commit.kid), NOT against the commit.public_key field embedded in the record.
 * The commit.public_key is treated as metadata only. If an attacker tampers
 * with a commit and pairs it with their own key+signature, verification will
 * fail because their public key won't match any kid in the trusted registry.
 *
 * BOTH FORMS ARE ACCEPTED. With no `opts.hybrid`, this is byte-for-byte the v1
 * verifier it has always been: same checks, same result object, no additional
 * fields. With `opts.hybrid`, the presented EP-COMMIT-HYBRID-v1 proof must ALSO
 * verify under both algorithms over the verifier's own recomputed canonical
 * fields, and `required: true` refuses a commit that arrives without one.
 * Inside a hybrid proof, one leg alone never verifies (see lib/commit-hybrid.js).
 *
 * @param commit_id_or_token - Commit ID to verify
 * @param opts - optional relying-party pins; omitted means v1 behaviour exactly
 */
export async function verifyCommit(
  commit_id_or_token: string,
  opts: VerifyCommitOptions = {},
): Promise<VerifyCommitResult> {
  const reasons: string[] = [];

  // ── Fetch commit from DB — trust-bearing, MUST fail closed ──
  // Verification without DB access must deny, not degrade to unknown.
  const supabase = requireServiceClient();

  const { data: commit, error: fetchError } = await supabase
    .from('commits')
    .select('*')
    .eq('commit_id', commit_id_or_token)
    .maybeSingle();

  if (fetchError) {
    throw new ProtocolWriteError(
      `Commit verification failed — DB error: ${fetchError.message}`,
      { status: 500, code: 'COMMIT_VERIFY_DB_ERROR', cause: fetchError as any }
    );
  }

  if (!commit) {
    return { valid: false, status: 'not_found', reasons: ['not_found'] };
  }

  // ── Check expiry (auto-expire if past) ──
  const now = new Date();
  if (commit.status === 'active' && new Date(commit.expires_at) < now) {
    // Auto-expire
    await supabase
      .from('commits')
      .update({ status: 'expired' })
      .eq('commit_id', commit.commit_id)
      .eq('status', 'active');
    commit.status = 'expired';
  }

  // ── Check status ──
  if (commit.status !== 'active') {
    reasons.push(commit.status);
    return {
      valid: false,
      status: commit.status,
      decision: commit.decision,
      expires_at: commit.expires_at,
      reasons,
    };
  }

  // ── Check nonce replay (does this nonce appear on a *different* commit?) ──
  if (commit.nonce) {
    const { data: dupeRows, error: dupeError } = await supabase
      .from('commits')
      .select('commit_id')
      .eq('nonce', commit.nonce)
      .neq('commit_id', commit.commit_id)
      .limit(1);

    if (dupeError) {
      throw new ProtocolWriteError(
        `Commit replay check failed: ${dupeError.message}`,
        { status: 503, code: 'COMMIT_REPLAY_CHECK_FAILED', cause: dupeError as any }
      );
    }

    if (dupeRows && dupeRows.length > 0) {
      reasons.push('nonce_reuse');
      return {
        valid: false,
        status: commit.status,
        decision: commit.decision,
        expires_at: commit.expires_at,
        reasons,
      };
    }
  }

  // ── Verify signature against TRUSTED KEY REGISTRY ──
  // Look up the public key by kid from the trusted registry, NOT from the
  // commit record. The commit.public_key is metadata only and must not be
  // used as the verification authority.
  // A row without a kid predates the column and was signed by the first key,
  // whatever the current label is.
  const kid = commit.kid || DEFAULT_SIGNING_KEY_ID;

  // Ensure the key registry is populated (triggers keypair init if needed)
  ensureKeypair();

  const trustedPublicKey = getTrustedKey(kid);
  if (!trustedPublicKey) {
    reasons.push('unknown_kid');
    return {
      valid: false,
      status: commit.status,
      decision: commit.decision,
      expires_at: commit.expires_at,
      reasons,
    };
  }

  // ── Emergency commit-key revocation (T6) ──
  // A revoked signing kid is treated as compromised: EVERY commit bearing it is
  // rejected, regardless of an otherwise-valid signature, so a leaked key cannot
  // continue to sustain authorizations. Legitimate commits are re-issued under a
  // fresh kid.
  if (await isKidRevoked(supabase, kid)) {
    reasons.push('kid_revoked');
    return {
      valid: false,
      status: commit.status,
      decision: commit.decision,
      expires_at: commit.expires_at,
      reasons,
    };
  }

  const canonicalFields = {
    commit_id: commit.commit_id,
    entity_id: commit.entity_id,
    kid,
    principal_id: commit.principal_id,
    counterparty_entity_id: commit.counterparty_entity_id,
    delegation_id: commit.delegation_id,
    action_type: commit.action_type,
    decision: commit.decision,
    scope: commit.scope,
    max_value_usd: commit.max_value_usd != null ? Number(commit.max_value_usd) : null,
    context: commit.context,
    nonce: commit.nonce,
    expires_at: normalizeInstant(commit.expires_at),
    created_at: normalizeInstant(commit.created_at),
  };

  const canonicalPayload = buildCanonicalPayload(canonicalFields);
  const signatureValid = verifySignature(canonicalPayload, commit.signature, trustedPublicKey);

  if (!signatureValid) {
    reasons.push('invalid_signature');
    return {
      valid: false,
      status: commit.status,
      decision: commit.decision,
      expires_at: commit.expires_at,
      reasons,
    };
  }

  // --- OPT-IN hybrid pin (EP-COMMIT-HYBRID-v1) -----------------------------
  // Skipped entirely when the caller supplied no pin, so the default result
  // object below is exactly the one v1 callers have always received.
  const hybridPin = opts && typeof opts === 'object' ? opts.hybrid : undefined;
  if (hybridPin) {
    const hasProof = hybridPin.proof !== undefined && hybridPin.proof !== null;
    if (!hasProof) {
      if (hybridPin.required) {
        reasons.push('hybrid_proof_missing');
        return {
          valid: false,
          status: commit.status,
          decision: commit.decision,
          expires_at: commit.expires_at,
          reasons,
          hybrid: null,
        };
      }
    } else {
      // Bytes are rebuilt from the fields the verifier recomputed above, never
      // from anything the proof carries.
      const hybridResult = await verifyCommitHybridProof(
        canonicalFields as Record<string, unknown>,
        hybridPin.proof,
        hybridPin.keys ?? null,
      );
      if (!hybridResult.verified) {
        reasons.push(`hybrid_proof_invalid:${hybridResult.reason}`);
        return {
          valid: false,
          status: commit.status,
          decision: commit.decision,
          expires_at: commit.expires_at,
          reasons,
          hybrid: hybridResult,
        };
      }
      return {
        valid: true,
        status: 'active',
        decision: commit.decision,
        expires_at: commit.expires_at,
        reasons: [],
        hybrid: hybridResult,
      };
    }
  }

  return {
    valid: true,
    status: 'active',
    decision: commit.decision,
    expires_at: commit.expires_at,
    reasons: [],
  };
}

/**
 * Revoke an active commit.
 *
 * @param commit_id - Commit to revoke
 * @param reason - Why the commit is being revoked
 */
export async function revokeCommit(
  commit_id: string,
  reason: string,
): Promise<{ success: boolean; commit_id: string; reason?: string }> {
  if (!commit_id) {
    throw new CommitError('commit_id is required', 400, 'VALIDATION_ERROR');
  }
  if (!reason) {
    throw new CommitError('reason is required for revocation', 400, 'VALIDATION_ERROR');
  }

  // Trust-bearing: revocation MUST fail closed — a failed revocation means
  // an active commit remains usable when it should have been invalidated.
  const supabase = requireServiceClient();

  // Fetch current state
  const { data: commit, error: fetchError } = await supabase
    .from('commits')
    .select('status, entity_id, scope')
    .eq('commit_id', commit_id)
    .maybeSingle();

  if (fetchError) {
    throw new ProtocolWriteError(
      `Failed to fetch commit for revocation: ${fetchError.message}`,
      { status: 500, code: 'REVOCATION_FETCH_FAILED', cause: fetchError as any }
    );
  }
  if (!commit) {
    throw new CommitError('Commit not found', 404, 'NOT_FOUND');
  }

  // Only active commits can be revoked — terminal states are immutable
  if (commit.status !== 'active') {
    throw new CommitError(
      `Cannot revoke commit in '${commit.status}' state — terminal states are immutable`,
      409, 'INVALID_STATE_TRANSITION'
    );
  }

  // A gate decision is used up by the commit that was made from it. That commit
  // would stay valid, so it is the one to revoke.
  if (commit.scope?.gate_binding_hash) {
    const { data: made, error: madeError } = await supabase
      .from('commits')
      .select('commit_id')
      .eq('entity_id', commit.entity_id)
      .contains('context', { gate_ref: commit_id })
      .limit(1);
    if (madeError) {
      throw new CommitError(`Failed to look up the use of the gate decision: ${madeError.message}`, 500, 'DB_ERROR');
    }
    if (made?.length) {
      throw new CommitError(
        `This gate decision was already used to issue commit ${made[0].commit_id}. Revoke that commit instead.`,
        409, 'GATE_ALREADY_CONSUMED'
      );
    }
  }

  const now = new Date().toISOString();
  const { data: revoked, error: updateError } = await supabase
    .from('commits')
    .update({ status: 'revoked', revoked_reason: reason, revoked_at: now })
    .eq('commit_id', commit_id)
    .eq('status', 'active') // Postgres checks this again under the row lock
    .select('commit_id');

  if (updateError) {
    throw new CommitError(`Failed to revoke commit: ${updateError.message}`, 500, 'DB_ERROR');
  }
  if (!revoked?.length) {
    throw new CommitError(
      'Cannot revoke commit: it was used, revoked or expired in the meantime',
      409, 'INVALID_STATE_TRANSITION'
    );
  }

  return { success: true, commit_id };
}

/**
 * Fulfill an active commit (action completed successfully).
 *
 * @param commit_id - Commit to fulfill
 * @returns The updated commit record
 */
export async function fulfillCommit(commit_id: string): Promise<CommitRecord> {
  if (!commit_id) {
    throw new CommitError('commit_id is required', 400, 'VALIDATION_ERROR');
  }

  // Trust-bearing: fulfillment MUST fail closed.
  const supabase = requireServiceClient();

  // Fetch current state
  const { data: commit, error: fetchError } = await supabase
    .from('commits')
    .select('*')
    .eq('commit_id', commit_id)
    .maybeSingle();

  if (fetchError) {
    throw new ProtocolWriteError(
      `Failed to fetch commit for fulfillment: ${fetchError.message}`,
      { status: 500, code: 'FULFILLMENT_FETCH_FAILED', cause: fetchError as any }
    );
  }
  if (!commit) {
    throw new CommitError('Commit not found', 404, 'NOT_FOUND');
  }

  // Auto-expire check
  if (commit.status === 'active' && new Date(commit.expires_at) < new Date()) {
    await supabase
      .from('commits')
      .update({ status: 'expired' })
      .eq('commit_id', commit_id)
      .eq('status', 'active');
    throw new CommitError('Commit has expired', 409, 'COMMIT_EXPIRED');
  }

  // Only active commits can be fulfilled — terminal states are immutable
  if (commit.status !== 'active') {
    throw new CommitError(
      `Cannot fulfill commit in '${commit.status}' state — terminal states are immutable`,
      409, 'INVALID_STATE_TRANSITION'
    );
  }

  const now = new Date().toISOString();
  const { data: updated, error: updateError } = await supabase
    .from('commits')
    .update({ status: 'fulfilled', fulfilled_at: now })
    .eq('commit_id', commit_id)
    .eq('status', 'active')
    .select()
    .single();

  if (updateError) {
    throw new CommitError(`Failed to fulfill commit: ${updateError.message}`, 500, 'DB_ERROR');
  }

  return updated;
}

/**
 * Get current commit status and metadata. Auto-expires if past expires_at.
 *
 * @returns Commit record or null if not found
 */
export async function getCommitStatus(commit_id: string): Promise<CommitRecord | null> {
  if (!commit_id) {
    throw new CommitError('commit_id is required', 400, 'VALIDATION_ERROR');
  }

  // Trust-bearing: commit status lookup MUST fail closed.
  // Returning null when DB is down could cause callers to treat a valid
  // commit as non-existent.
  const supabase = requireServiceClient();

  const { data: commit, error } = await supabase
    .from('commits')
    .select('*')
    .eq('commit_id', commit_id)
    .maybeSingle();

  if (error) {
    throw new ProtocolWriteError(
      `Failed to fetch commit status: ${error.message}`,
      { status: 500, code: 'COMMIT_STATUS_FETCH_FAILED', cause: error as any }
    );
  }
  if (!commit) {
    return null;
  }

  // Auto-expire if past expiry
  if (commit.status === 'active' && new Date(commit.expires_at) < new Date()) {
    await supabase
      .from('commits')
      .update({ status: 'expired' })
      .eq('commit_id', commit_id)
      .eq('status', 'active');
    commit.status = 'expired';
  }

  return commit;
}

/**
 * Refuses a receipt that does not exist, or that is about somebody else: it has
 * to be about the entity of the commit, or about the agent that acted for that
 * entity under the commit's delegation. A lookup that fails is not an answer, so
 * nothing is bound then.
 */
async function assertReceiptBelongsToCommit(
  supabase: ReturnType<typeof getServiceClient>,
  commit: { entity_id: string; delegation_id: string | null },
  receipt_id: string,
): Promise<void> {
  const lookupFailed = (what: string, cause: unknown) => new ProtocolWriteError(
    `Failed to fetch the ${what} for receipt binding`,
    { status: 500, code: 'BIND_RECEIPT_FETCH_FAILED', cause: cause as any },
  );

  const { data: receipt, error: receiptError } = await supabase
    .from('receipts')
    .select('entity_id')
    .eq('receipt_id', receipt_id)
    .maybeSingle();
  if (receiptError) throw lookupFailed('receipt', receiptError);
  if (!receipt) throw new CommitError('Receipt not found', 404, 'RECEIPT_NOT_FOUND');

  const about = [commit.entity_id];
  if (commit.delegation_id) {
    const { data: delegation, error: delegationError } = await supabase
      .from('delegations')
      .select('principal_id, agent_entity_id')
      .eq('delegation_id', commit.delegation_id)
      .maybeSingle();
    if (delegationError) throw lookupFailed('delegation', delegationError);
    if (delegation?.principal_id === commit.entity_id) about.push(delegation.agent_entity_id);
  }

  // A receipt names its entity by the row ID, a commit and a delegation by the
  // entity ID. An entity ID is never read as a row ID here.
  const { data: entities, error: entityError } = await supabase
    .from('entities')
    .select('id')
    .in('entity_id', about);
  if (entityError) throw lookupFailed('entity', entityError);
  if (!(entities ?? []).some((entity) => entity.id === receipt.entity_id)) {
    throw new CommitError('The receipt is about another entity than this commit', 409, 'RECEIPT_ENTITY_MISMATCH');
  }
}

/**
 * Bind a receipt to an ACTIVE commit for post-action accountability.
 * This links the pre-action authorization (commit) to the post-action record (receipt).
 * The receipt has to exist and to be about the commit's entity, or about the
 * agent that acted for it under the commit's delegation.
 *
 * The link is append-only: once a commit reaches a terminal state
 * (fulfilled/revoked/expired) its receipt is immutable and cannot be rebound.
 */
export async function bindReceiptToCommit(
  commit_id: string,
  receipt_id: string,
): Promise<{ success: boolean; commit_id: string; receipt_id: string }> {
  if (!commit_id || !receipt_id) {
    throw new CommitError('commit_id and receipt_id are required', 400, 'VALIDATION_ERROR');
  }

  // Trust-bearing: receipt binding MUST fail closed.
  const supabase = requireServiceClient();

  // receipt_id must be selected: the first-write-wins idempotency guard below
  // reads commit.receipt_id. Selecting only status left it undefined, so the
  // guard was dead — a legitimate re-bind of the SAME receipt (idempotent retry
  // of the bind->fulfill flow) fell through to the `receipt_id IS NULL` mutation
  // and 409'd instead of returning success. (Bug surfaced by lib/ type-checking.)
  const { data: commit, error: fetchError } = await supabase
    .from('commits')
    .select('status, receipt_id, entity_id, delegation_id')
    .eq('commit_id', commit_id)
    .maybeSingle();

  if (fetchError) {
    throw new ProtocolWriteError(
      `Failed to fetch commit for receipt binding: ${fetchError.message}`,
      { status: 500, code: 'BIND_RECEIPT_FETCH_FAILED', cause: fetchError as any }
    );
  }
  if (!commit) {
    throw new CommitError('Commit not found', 404, 'NOT_FOUND');
  }

  // Receipts may only be bound to an ACTIVE commit. Once a commit reaches a
  // terminal state the authorization->receipt link is append-only: rebinding
  // would overwrite the receipt already recorded against a completed
  // authorization, breaking the integrity of the pre-auth -> outcome chain.
  if (commit.status !== 'active') {
    throw new CommitError(
      `Cannot bind receipt to commit in '${commit.status}' state — terminal states are immutable`,
      409, 'INVALID_STATE_FOR_RECEIPT'
    );
  }

  // First-write-wins: the link is append-only even WHILE the commit is
  // active. Binding a DIFFERENT receipt over one already recorded is refused.
  if (commit.receipt_id && commit.receipt_id !== receipt_id) {
    throw new CommitError(
      'Cannot bind receipt: a different receipt is already bound to this commit',
      409, 'RECEIPT_ALREADY_BOUND'
    );
  }

  await assertReceiptBelongsToCommit(supabase, commit, receipt_id);

  // Re-binding the SAME receipt is an idempotent retry (the bind->fulfill flow
  // may legitimately be re-run when fulfillment fails). It is checked like a
  // first bind, so a commit cannot be completed with a receipt that an earlier
  // version stored unchecked.
  if (commit.receipt_id === receipt_id) {
    return { success: true, commit_id, receipt_id };
  }

  // Guard the MUTATION, not just the response: the UPDATE is atomic on
  // status='active' AND receipt_id IS NULL, so a commit that was fulfilled,
  // revoked, or bound concurrently (after the read above) can never have its
  // receipt overwritten — Postgres re-evaluates the predicate under the row
  // lock, so the second of two concurrent binds matches 0 rows. A 0-row
  // result means the commit left active or lost the bind race — reject.
  const { data: updatedRows, error: updateError } = await supabase
    .from('commits')
    .update({ receipt_id })
    .eq('commit_id', commit_id)
    .eq('status', 'active')
    .is('receipt_id', null) // first-write-wins: never overwrite a bound receipt
    .select('commit_id');

  if (updateError) {
    throw new CommitError(`Failed to bind receipt: ${updateError.message}`, 500, 'DB_ERROR');
  }
  if (!updatedRows || updatedRows.length === 0) {
    throw new CommitError(
      'Cannot bind receipt: commit is no longer active or a receipt is already bound',
      409, 'INVALID_STATE_FOR_RECEIPT'
    );
  }

  return { success: true, commit_id, receipt_id };
}

// ── Testing utilities ───────────────────────────────────────────────────────

/**
 * Reset cached keypair, nonce set, and trusted key registry. For testing only.
 * @private
 */
export function _resetForTesting(): void {
  _cachedKeypair = null;
  _usedNonces.clear();
  _trustedKeyRegistry.clear();
}

/**
 * Expose internal helpers for unit testing.
 * @private
 */
export const _internals = {
  buildCanonicalPayload,
  normalizeInstant,
  signPayload,
  verifySignature,
  consultFipsIssuancePolicy,
  newCommitId,
  newNonce,
  getPublicKeyBase64: () => ensureKeypair().publicKeyBase64,
  getAllTrustedKeys,
  getTrustedKey,
  registerTrustedKey,
  VALID_ACTIONS,
  VALID_DECISIONS,
  TERMINAL_STATUSES,
  DEFAULT_EXPIRY_MS,
  MAX_NONCE_CACHE_SIZE,
  _trackNonce,
  _usedNonces,
};
