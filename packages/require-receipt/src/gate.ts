/**
 * @emilia-protocol/require-receipt — makeReceiptGate
 * @license Apache-2.0
 *
 * The canonical, hardened Receipt-Required gate. Encodes, in ONE reviewed place,
 * the three properties that are easy to get wrong when hand-rolling a guard:
 *
 *   1. TARGET BINDING — a receipt is bound to the exact resource, not just the
 *      action type, so a valid receipt for resource A cannot act on resource B.
 *   2. CONSUME-BEFORE-RETRY (+ replay safety) — a receipt is RESERVED before the
 *      side effect and permanently COMMITTED after any execution attempt. Once
 *      execution begins, an exception cannot distinguish "nothing happened"
 *      from "the effect happened but its response was lost", so automatic retry
 *      would risk duplicating an irreversible action.
 *   3. SANITIZED REJECTIONS — a refusal returns only a `{ reason }` code, never
 *      the verified receipt's signer/subject/library detail.
 *
 * Prefer `gate.run(receipt, { target }, fn)` — it orchestrates verify → reserve →
 * attempt → commit so a caller cannot get the ordering wrong. Use the lower-level
 * `check` / `commit` / `release` only when you can prove the effect has not begun.
 */
import {
  verifyEmiliaReceipt,
  receiptChallenge,
  RECEIPT_REQUIRED_STATUS,
  evaluateReceiptAssurance,
  receiptAssuranceTier,
  requiredAssuranceClass,
  pinnedAudience,
  approvalActionHash,
} from './index.js';

type AnyRecord = Record<string, any>;

/**
 * A gate refusal. `ok: false` is the discriminant, so a caller narrows with a
 * plain `if (result.ok)` instead of reaching for a cast. The body carries only
 * the sanitized challenge plus a `{ reason }` code.
 */
export type ReceiptGateRefusal = {
  ok: false;
  status: number;
  body: AnyRecord;
};

/** A verified-and-reserved receipt, before the side effect runs. */
export type ReceiptGateCheckAccepted = {
  ok: true;
  receiptId: string;
  outcome: any;
  signer?: string;
  subject?: any;
  boundAction: string;
};

export type ReceiptGateCheckResult = ReceiptGateCheckAccepted | ReceiptGateRefusal;

/** A completed side effect whose approval has been permanently consumed. */
export type ReceiptGateRunAccepted<T = unknown> = {
  ok: true;
  receiptId: string;
  outcome: any;
  signer?: string;
  result: T;
};

export type ReceiptGateRunResult<T = unknown> = ReceiptGateRunAccepted<T> | ReceiptGateRefusal;

/** The side effect `run()` orchestrates: verify and reserve, attempt, commit. */
export type GateEffect<T = unknown> = (checkResult: AnyRecord) => T | Promise<T>;

/** Default process-local atomic store. Fleets must pass an ownership-fenced
 * shared store implementing the same reserve/commit/release contract. */
function inMemoryStore() {
  const states = new Map();
  return {
    durable: false,
    ownershipFenced: true,
    async reserve(id: string) {
      if (states.has(id)) return false;
      states.set(id, 'reserved');
      return true;
    },
    async commit(id: string) {
      if (states.get(id) !== 'reserved') throw new Error('consumption reservation not owned');
      states.set(id, 'committed');
      return true;
    },
    async release(id: string) {
      if (states.get(id) !== 'reserved') throw new Error('consumption reservation not owned');
      states.delete(id);
      return true;
    },
  };
}

function normalizeTarget(target: any) {
  if (target === undefined || target === null) return null;
  if (Array.isArray(target)) return target.map(String).sort().join(',');
  return String(target);
}

const TIER_RANK: Record<string, number> = { software: 0, class_a: 1, quorum: 2 };

export { receiptAssuranceTier };

/**
 * Build a hardened Receipt-Required gate for one action type.
 *
 * @param {object} [opts]
 * @param {string|((target:any)=>string)} [opts.action]  base action_type, or a fn
 *   that derives the fully-bound action from the target. Required at runtime
 *   (throws when absent); optional in the type so a `{}` default is well-formed.
 *   A function that returns no name refuses the call (`action_not_named`).
 * @param {string[]} [opts.trustedKeys]      issuer SPKI keys you trust (recommended).
 * @param {string|string[]} [opts.audience] the value, or values, that name you in
 *   receipts. An issuer that serves several relying parties with one key, such as the
 *   EMILIA hosted service, says in every receipt for whom it is. Such a receipt opens
 *   this gate only when it names a value given here (`audience_mismatch`,
 *   `audience_unpinned`), and once this is set a receipt has to name one
 *   (`audience_missing`). An empty value throws here (`audience_option_invalid`).
 * @param {boolean} [opts.allowInlineKey=false] also accept the receipt's own key
 *   (proves integrity, NOT issuer trust) — demo only; leave off in production.
 * @param {number} [opts.maxAgeSec=900]
 * @param {string[]} [opts.allowedOutcomes=['allow','allow_with_signoff']]
 * @param {boolean} [opts.allowUnrecordedApproval=false] accept `allow_with_signoff`
 *   on the issuer's word. By default the receipt must record the approval or
 *   carry evidence of it that verifies; see verifyEmiliaReceipt. Has no effect at
 *   Class A and quorum, where the approval itself is verified.
 * @param {number} [opts.statusCode=428]
 * @param {string} [opts.manifestUrl]
 * @param {'software'|'class_a'|'quorum'} [opts.assuranceClass] level a receipt must
 *   prove; `software` when left out. `assurance_class` is an accepted alias. Any
 *   other spelling throws here instead of becoming the weakest level.
 * @param {object} [opts.quorum]
 * @param {{authorization_endpoint:string,flow:'EP-APPROVAL-v1'}} [opts.authorization]
 *   relying-party-pinned acquisition descriptor exposed in challenges.
 * @param {string[]} [opts.requiredFields] exact material action fields an
 *   acquisition request and later execution observation must bind.
 * @param {{field:string}} [opts.caidSelector] CAID field required by the
 *   acquisition contract. CAID identifies content; it never grants authority.
 * @param {object} [opts.quorumPolicy] relying-party-pinned organizational quorum rule
 * @param {Record<string, any>} [opts.approverKeys] pinned approver keys (assurance eval).
 * @param {Record<string, any>} [opts.approver_keys] snake_case alias of approverKeys.
 * @param {(receipt:any, requiredTier:string, ctx:any)=>any} [opts.verifyAssurance]
 *   optional override for assurance evaluation.
 * @param {string} [opts.rpId] expected WebAuthn RP ID for Class-A assurance checks.
 * @param {string[]} [opts.allowedOrigins] allowed WebAuthn origins for Class-A checks.
 * @param {{reserve:(id:string)=>Promise<boolean>|boolean,
 *   commit:(id:string)=>Promise<boolean>|boolean,
 *   release:(id:string)=>Promise<boolean>|boolean}} [opts.store]
 *   Atomic ownership-fenced consumption store; defaults to process-local memory.
 *   Fleet stores MUST make reserve() an atomic insert-if-absent and MUST leave an
 *   uncertain reservation closed until operator reconciliation.
 */
export function makeReceiptGate(opts: AnyRecord = {}) {
  const {
    action,
    trustedKeys = [],
    allowInlineKey = false,
    maxAgeSec = 900,
    allowedOutcomes,
    allowUnrecordedApproval = false,
    statusCode = RECEIPT_REQUIRED_STATUS,
    manifestUrl,
    quorum,
    authorization,
    requiredFields,
    required_fields,
    caidSelector,
    caid_selector,
    quorumPolicy,
    approverKeys,
    approver_keys,
    verifyAssurance,
    rpId,
    allowedOrigins,
    store = inMemoryStore(),
  } = opts;

  if (!action) throw new Error('makeReceiptGate: `action` is required');
  for (const method of ['reserve', 'commit', 'release']) {
    if (typeof store?.[method] !== 'function') {
      throw new Error(`makeReceiptGate: store must implement atomic ${method}(); legacy {has, add} stores are not fleet-safe`);
    }
  }

  const boundActionFor = (target: any): string => {
    const base = typeof action === 'function' ? action(target) : action;
    if (typeof action === 'function') return base; // fn already folds in the target
    const t = normalizeTarget(target);
    return t === null ? base : `${base}:${t}`;
  };

  const requiredTier = requiredAssuranceClass(opts, 'makeReceiptGate') ?? 'software';
  const audience = pinnedAudience(opts, 'makeReceiptGate');
  // receiptId -> the approval reserved with it. Losing this map (a restart, or
  // commit() from another process) leaves the approval reserved, never spendable.
  const reservedApprovals = new Map<string, string>();
  const pinnedRequiredFields = requiredFields ?? required_fields;
  const pinnedCaidSelector = caidSelector ?? caid_selector;
  const needsObservedAction = Boolean(authorization || pinnedRequiredFields || pinnedCaidSelector);
  const challengeOpts = (actionHash?: string) => ({
    statusCode,
    manifestUrl,
    assuranceClass: requiredTier,
    quorum,
    maxAgeSec,
    // Do not advertise a machine-completable acquisition endpoint unless the
    // relying party has projected and hashed the exact system-of-record action.
    authorization: actionHash ? authorization : undefined,
    requiredFields: pinnedRequiredFields,
    caidSelector: pinnedCaidSelector,
    actionHash,
  });

  /** @returns {{ok:false, status:number, body:any}} */
  function refuse(boundAction: string, reason: string, actionHash?: string): ReceiptGateRefusal {
    return {
      ok: false,
      status: statusCode,
      body: { ...receiptChallenge(boundAction, `Receipt rejected: ${reason}.`, challengeOpts(actionHash)), rejected: { reason } },
    };
  }

  /**
   * Verify + reserve a receipt WITHOUT consuming it. On ok, the caller MUST
   * later call commit(receiptId) after an execution attempt, or release(receiptId)
   * only when it can prove the external effect never began.
   * @returns {Promise<{ok:true, receiptId, outcome, signer, subject, boundAction}
   *          | {ok:false, status, body}>}
   */
  async function check(receipt: AnyRecord | null | undefined, {
    target,
    observedAction,
  }: { target?: any; observedAction?: AnyRecord } = {}): Promise<ReceiptGateCheckResult> {
    const boundAction = boundActionFor(target);
    // An `action` function that finds no name leaves nothing to compare a receipt
    // with. A receipt for any other action would then open this call.
    if (typeof boundAction !== 'string' || boundAction.trim() === '') {
      return refuse('', 'action_not_named');
    }
    let observedHash: string | undefined;
    if (observedAction !== undefined) {
      try { observedHash = approvalActionHash(observedAction); } catch {
        return refuse(boundAction, 'observed_action_invalid');
      }
    }
    if (needsObservedAction && !observedHash) {
      return refuse(boundAction, 'observed_action_required');
    }

    if (!receipt) {
      return {
        ok: false,
        status: statusCode,
        body: receiptChallenge(boundAction, 'This action requires an accountable, verifiable authorization receipt.', challengeOpts(observedHash)),
      };
    }

    const v = verifyEmiliaReceipt(receipt, {
      trustedKeys,
      allowInlineKey,
      audience,
      action: boundAction,
      maxAgeSec,
      allowedOutcomes,
      actionHash: observedHash,
      requiredFields: pinnedRequiredFields,
      caidSelector: pinnedCaidSelector,
      // Above the software tier, the approval itself is verified below.
      allowUnrecordedApproval: requiredTier !== 'software' || allowUnrecordedApproval,
      approverKeys, approver_keys, verifyAssurance, rpId, allowedOrigins, quorumPolicy,
    });
    if (!v.ok) return refuse(boundAction, v.reason || 'receipt_invalid', observedHash); // sanitized: reason code only

    // No receipt_id means no consumption identity: every no-id receipt collapses
    // to the same empty consume key, so the reservation below would neither
    // identify nor protect this receipt. Refuse before touching the store, as
    // app/api/v1/guarded and packages/gate already do (redteam HI-5).
    const receiptId = typeof v.receipt_id === 'string' ? v.receipt_id.trim() : '';
    if (receiptId === '') {
      return refuse(boundAction, 'missing_receipt_id', observedHash);
    }

    const assurance = evaluateReceiptAssurance(receipt, requiredTier, {
      approverKeys, approver_keys, verifyAssurance, rpId, allowedOrigins, quorumPolicy,
      requiredFields: pinnedRequiredFields,
    });
    if (!assurance.ok || (TIER_RANK[assurance.have] ?? 0) < (TIER_RANK[requiredTier] ?? 0)) {
      return refuse(boundAction, assurance.reason || 'assurance_too_low', observedHash);
    }

    let reserved;
    try {
      reserved = await store.reserve(receiptId);
    } catch {
      return refuse(boundAction, 'consumption_store_unavailable', observedHash);
    }
    if (reserved !== true) return refuse(boundAction, 'replay_refused', observedHash);
    // The issuer picks receipt ids, so an issuer could wrap one human approval
    // in many receipts. When an embedded approval earned the tier, spend it too.
    if (requiredTier !== 'software' && typeof assurance.approvalId === 'string') {
      const approvalKey = `approval:${assurance.approvalId}`;
      let approvalReserved;
      try {
        approvalReserved = await store.reserve(approvalKey);
        if (approvalReserved !== true) await store.release(receiptId);
      } catch {
        return refuse(boundAction, 'consumption_store_unavailable', observedHash);
      }
      if (approvalReserved !== true) return refuse(boundAction, 'replay_refused', observedHash);
      reservedApprovals.set(receiptId, approvalKey);
    }
    return { ok: true, receiptId, outcome: v.outcome, signer: v.signer, subject: v.subject, boundAction };
  }

  /** Finalize one-time consumption after an execution attempt begins. */
  async function commit(receiptId: string) {
    const approvalKey = reservedApprovals.get(receiptId);
    if (approvalKey !== undefined) {
      if (await store.commit(approvalKey) !== true) throw new Error('consumption commit failed closed');
      reservedApprovals.delete(receiptId);
    }
    const committed = await store.commit(receiptId);
    if (committed !== true) throw new Error('consumption commit failed closed');
  }

  /** Release only when the caller can prove the external effect never began. */
  async function release(receiptId: string) {
    const approvalKey = reservedApprovals.get(receiptId);
    if (approvalKey !== undefined) {
      if (await store.release(approvalKey) !== true) throw new Error('consumption release failed closed');
      reservedApprovals.delete(receiptId);
    }
    const released = await store.release(receiptId);
    if (released !== true) throw new Error('consumption release failed closed');
  }

  /**
   * The safe path: verify+reserve, run the side effect, then commit regardless
   * of its return value. An exception after invocation is an indeterminate
   * outcome and MUST consume the approval to prevent duplicate execution.
   * Receives the check result: fn({ receiptId, outcome, signer, ... }).
   * @returns {Promise<{ok:true, receiptId, outcome, signer, result}|{ok:false, status, body}>}
   */
  async function run<T = unknown>(
    receipt: AnyRecord | null | undefined,
    ctx: AnyRecord | GateEffect<T> = {},
    fn?: GateEffect<T>,
  ): Promise<ReceiptGateRunResult<Awaited<T>>> {
    // `AnyRecord` also admits callables, so a bare `typeof` test narrows to the
    // structureless `Function`. Name the effect signature in a type guard so the
    // two-argument form resolves without a cast.
    const isEffect = (value: AnyRecord | GateEffect<T>): value is GateEffect<T> => typeof value === 'function';
    if (isEffect(ctx)) { fn = ctx; ctx = {}; }
    if (typeof fn !== 'function') throw new Error('makeReceiptGate.run: fn is required');
    // The caller keeps the observed action, and the store takes its time. A record that is
    // edited in place meanwhile is not the action that was compared.
    const observedDigest = () => {
      const { observedAction } = (ctx || {}) as AnyRecord;
      try { return observedAction === undefined ? undefined : approvalActionHash(observedAction); } catch { return null; }
    };
    const compared = observedDigest();
    const c = await check(receipt, ctx || {});
    if (!c.ok) return c;
    const receiptId = c.receiptId;
    if (typeof receiptId !== 'string') throw new Error('makeReceiptGate.run: receipt id is required');
    if (observedDigest() !== compared) {
      await release(receiptId); // nothing has run
      return refuse(c.boundAction, 'observed_action_changed', compared ?? undefined);
    }
    let attempted = false;
    let committed = false;
    try {
      attempted = true;
      const result = await fn(c);
      await commit(receiptId);
      committed = true;
      return { ok: true, receiptId, outcome: c.outcome, signer: c.signer, result };
    } catch (err) {
      if (attempted && !committed) {
        try {
          await commit(receiptId); // effect may have occurred before the exception
        } catch (commitError) {
          if (err && typeof err === 'object') {
            (err as Record<string, unknown>).consumption_error =
              String(commitError instanceof Error ? commitError.message : commitError);
          }
        }
      }
      throw err;
    }
  }

  return { check, commit, release, run, boundActionFor };
}
