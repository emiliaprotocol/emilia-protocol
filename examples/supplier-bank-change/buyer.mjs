// SPDX-License-Identifier: Apache-2.0
// The company that pays. It changes a supplier's bank account only when
//   1. the supplier's own approver signed yes to exactly this change,
//   2. that person, and any agent that asked, can still act for the supplier
//      right now, and
//   3. the change has not been made already.
// Reference only. State is in memory in one process.
import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { verifyAssertion } from './approvals.mjs';

export const ACTION = 'supplier.bank_account.change';
const done = (status, reason) => (reason ? { status, reason } : { status });
const within = (ms, work) => {
  let timer;
  return Promise.race([work, new Promise((_, fail) => { timer = setTimeout(() => fail(new Error('timed out')), ms); })])
    .finally(() => clearTimeout(timer));
};

export function createBuyer({ approvals, approvalSite, mayAct, suppliers, records, now = Date.now, useSeconds = 5 * 86400, writeTimeoutMs = 30_000 }) {
  const operations = new Map();
  const seen = new Set(); // Every challenge ever received. One may never come back.
  const busy = new Map(); // supplier -> operation whose outcome is not settled
  const seconds = () => Math.floor(now() / 1000);

  /** What would really be written, built from our own records and the instruction. */
  const describe = (operation, supplierId, newAccount) => ({ action: ACTION, operation, supplier: supplierId,
    supplier_name: suppliers.get(supplierId).name, current_account: suppliers.get(supplierId).account, new_account: newAccount });

  async function request({ supplier: supplierId, new_account: newAccount, agent = null }) {
    const supplier = suppliers.get(supplierId);
    if (!supplier || !/^[a-z0-9-]{1,64}$/.test(newAccount ?? '')) return done('invalid');
    if (agent !== null && !Object.hasOwn(supplier.agents, agent)) return done('declined', 'unknown_agent');
    if (busy.has(supplierId)) return done('held', 'outcome_unknown'); // Settle the last change first.
    // Fixed now. If the supplier's contact changes later, the questions are still about whoever signed.
    const signer = structuredClone(supplier.approver);
    const parties = agent === null ? [signer] : [signer, structuredClone(supplier.agents[agent])];
    const operation = `chg_${crypto.randomBytes(9).toString('base64url')}`;
    const action = describe(operation, supplierId, newAccount);
    const made = await approvals.create({ approver: signer.person, action });
    const pair = [made.approve_challenge, made.refuse_challenge];
    const usable = pair.every((c) => typeof c === 'string' && Buffer.from(c, 'base64url').length >= 32
      && Buffer.from(c, 'base64url').toString('base64url') === c && !seen.has(c));
    if (!usable || pair[0] === pair[1]) return done('invalid', 'bad_challenges');
    pair.forEach((c) => seen.add(c));
    // Written down before the person is asked. This is what the challenges mean.
    operations.set(operation, { id: operation, supplierId, signer, parties, action, approval: made.approval,
      challenges: { approved: pair[0], refused: pair[1] }, decision: null, useBy: seconds() + useSeconds, effect: 'none' });
    return { status: 'waiting', operation, approval: made.approval };
  }

  /** Fetch the signed answer. Which challenge was signed says yes or no, not a label. */
  async function collect(operation) {
    const op = operations.get(operation);
    if (!op) return done('not_found');
    if (op.decision) return done(op.decision);
    const { assertion } = await approvals.result({ approval: op.approval });
    if (!assertion) return done('waiting');
    for (const [decision, challenge] of Object.entries(op.challenges)) {
      try {
        await verifyAssertion({ response: assertion, challenge, credential: op.signer.credential, ...approvalSite });
        op.decision ??= decision;
        return done(op.decision);
      } catch { /* It was not this one. */ }
    }
    return done('invalid', 'not_signed_by_the_approver');
  }

  /** Everything that needs no waiting. Runs before and after asking about authority. */
  function blocked(op, instruction) {
    if (instruction?.supplier !== op.action.supplier || instruction.new_account !== op.action.new_account) return done('declined', 'not_the_approved_change');
    if (op.effect === 'done') return done('changed');
    if (op.effect === 'not_done') return done('declined', 'approval_already_used');
    if (op.effect !== 'none' || busy.has(op.supplierId)) return done('held', 'outcome_unknown');
    if (op.decision === null) return done('waiting');
    if (op.decision !== 'approved') return done('declined', 'refused_by_approver');
    if (seconds() >= op.useBy) return done('declined', 'approval_expired');
    const now_ = suppliers.has(instruction.supplier) && describe(op.id, instruction.supplier, instruction.new_account);
    if (!now_ || !isDeepStrictEqual(now_, op.action)) return done('declined', 'not_the_approved_change');
    return null;
  }

  /** Make the change. `instruction` is what the payment worker was told to write. */
  async function apply(operation, instruction) {
    const op = operations.get(operation);
    if (!op) return done('not_found');
    const early = blocked(op, instruction);
    if (early) return early;

    const answers = await Promise.all(op.parties.map((party) => Promise.resolve(mayAct(party)).catch(() => 'unknown')));
    const late = blocked(op, instruction);
    if (late) return late;
    if (answers.includes('may_not_act')) return done('declined', 'no_longer_authorized');
    if (!answers.every((answer) => answer === 'may_act')) return done('held', 'could_not_confirm_authority');

    // Nothing waits between the last check and this reservation.
    op.effect = 'sending';
    busy.set(op.supplierId, op);
    try {
      const outcome = await within(writeTimeoutMs, records.write({ operation: op.id, supplier: op.supplierId, from: op.action.current_account, to: op.action.new_account }));
      if (outcome?.written !== true) throw new Error('no definite outcome');
    } catch {
      op.effect = 'unknown';
      return done('held', 'outcome_unknown');
    }
    return settle(op);
  }

  function settle(op) {
    suppliers.get(op.supplierId).account = op.action.new_account;
    op.effect = 'done';
    busy.delete(op.supplierId);
    return done('changed');
  }

  /**
   * After a lost reply, ask the system of record. This never writes again.
   * `find` must answer false only when the write can no longer land, for example
   * because that system has closed this operation. Anything less is not false.
   */
  async function reconcile(operation) {
    const op = operations.get(operation);
    if (op?.effect !== 'unknown') return done(op?.effect ?? 'not_found');
    const found = await records.find(operation);
    if (op.effect !== 'unknown') return done(op.effect);
    if (found === true) return settle(op);
    if (found !== false) return done('held', 'outcome_unknown');
    op.effect = 'not_done'; // The approval is spent. Trying again needs a new one.
    busy.delete(op.supplierId);
    return done('not_done');
  }
  return { request, collect, apply, reconcile };
}
