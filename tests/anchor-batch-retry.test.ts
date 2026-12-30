// SPDX-License-Identifier: Apache-2.0
//
// The anchor job across runs: what happens to a batch whose on-chain step fails,
// loses its answer, or is never recorded. The database and the chain are small
// in-memory stand-ins; the job and the lease are the real ones.

import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/lib/env', () => ({
  getBlockchainConfig: () => ({ network: 'mainnet', walletPrivateKey: chain.signer ? 'ab'.repeat(32) : undefined }),
  isProduction: () => false,
  getUpstashConfig: () => null,
}));

/** Every transaction that reached the chain, and how the next one is answered. */
const chain = vi.hoisted(() => ({
  signer: true,
  mined: [] as Array<{ hash: string; data: string }>,
  next: [] as Array<'refused' | 'answer lost' | 'timeout' | 'reverted' | 'replaced'>,
}));

vi.mock('viem', () => ({
  http: () => ({}),
  createWalletClient: () => ({
    sendTransaction: async ({ data }: { data: string }) => {
      if (chain.next[0] === 'refused') {
        chain.next.shift();
        throw new Error('insufficient funds for gas');
      }
      const hash = `0x${String(chain.mined.length + 1).padStart(64, '0')}`;
      chain.mined.push({ hash, data: Buffer.from(data.slice(2), 'hex').toString('utf8') });
      if (chain.next[0] === 'answer lost') {
        chain.next.shift();
        throw new Error('socket hang up');
      }
      return hash;
    },
  }),
  createPublicClient: () => ({
    waitForTransactionReceipt: async ({ hash }: { hash: string }) => {
      const outcome = chain.next.shift();
      if (outcome === 'timeout') throw new Error('timed out while waiting for the transaction');
      return {
        status: outcome === 'reverted' ? 'reverted' : 'success',
        transactionHash: outcome === 'replaced' ? `0x${'f'.repeat(64)}` : hash,
        blockNumber: 100n + BigInt(chain.mined.length),
      };
    },
  }),
}));
vi.mock('viem/accounts', () => ({ privateKeyToAccount: () => ({ address: '0xabc' }), toAccount: vi.fn() }));
vi.mock('viem/chains', () => ({ base: { id: 8453 }, baseSepolia: { id: 84532 } }));

const { buildMerkleTree, runAnchorBatch, verifyMerkleProof } = await import('../lib/blockchain.js');

type Row = Record<string, any>;

/** The two tables, the claim function of migration 075 and the filters the job uses. */
function database(receiptCount: number) {
  const receipts: Row[] = [];
  const batches: Row[] = [];
  const fail: { claim?: 'before' | 'after'; confirm?: boolean } = {};
  let clock = 0;
  const addReceipts = (n: number) => {
    for (let i = 0; i < n; i += 1) {
      const id = receipts.length + 1;
      receipts.push({
        receipt_id: `r${id}`, receipt_hash: String(id).padStart(64, '0'), created_at: `t${String(id).padStart(6, '0')}`,
        anchor_batch_id: null, merkle_proof: null, merkle_leaf_index: null,
      });
    }
  };
  addReceipts(receiptCount);

  function query(rows: Row[]) {
    let found = rows;
    let head = false;
    const q: any = {
      select: (_columns: string, options?: { head?: boolean }) => { head = Boolean(options?.head); return q; },
      is: (column: string, value: unknown) => { found = found.filter((r) => (r[column] ?? null) === value); return q; },
      not: (column: string, _op: string, value: unknown) => { found = found.filter((r) => (r[column] ?? null) !== value); return q; },
      eq: (column: string, value: unknown) => { found = found.filter((r) => r[column] === value); return q; },
      order: (column: string) => { found = [...found].sort((a, b) => (a[column] < b[column] ? -1 : 1)); return q; },
      limit: (n: number) => { found = found.slice(0, n); return q; },
      then: (resolve: (value: unknown) => unknown) => resolve(
        head ? { data: null, count: found.length, error: null } : { data: found.map((r) => ({ ...r })), error: null },
      ),
    };
    return q;
  }

  const client = {
    from: (table: string) => (table === 'receipts' ? query(receipts) : {
      ...query(batches),
      insert: async (row: Row) => {
        clock += 1;
        batches.push({ transaction_hash: null, skipped_onchain: false, created_at: `t${String(clock).padStart(6, '0')}`, ...row });
        return { error: null };
      },
      update: (values: Row) => ({
        eq: async (column: string, value: unknown) => {
          if (fail.confirm) { fail.confirm = false; return { error: { message: 'connection reset' } }; }
          for (const b of batches) if (b[column] === value) Object.assign(b, values);
          return { error: null };
        },
      }),
    }),
    rpc: async (_name: string, { p_updates }: { p_updates: Row[] }) => {
      const failed = fail.claim;
      fail.claim = undefined;
      if (failed !== 'before') {
        for (const { receipt_id, ...values } of p_updates) {
          const receipt = receipts.find((r) => r.receipt_id === receipt_id && r.anchor_batch_id === null);
          if (receipt) Object.assign(receipt, values);
        }
      }
      return { error: failed ? { message: 'connection reset' } : null };
    },
  };
  return { client, receipts, batches, fail, addReceipts };
}

type Database = ReturnType<typeof database>;
const confirmed = (db: Database) => db.batches.filter((b) => b.transaction_hash);
const run = (db: Database) => runAnchorBatch(db.client) as Promise<any>;

/** What must hold after any sequence of runs. */
function expectSound(db: Database) {
  for (const batch of confirmed(db)) {
    // The recorded transaction is on chain and carries this batch's root.
    expect(chain.mined.find((t) => t.hash === batch.transaction_hash)?.data).toBe(`EP:v2:${batch.batch_id}:${batch.merkle_root}`);
  }
  for (const receipt of db.receipts) {
    // At most one confirmed batch contains this receipt, and it is the one the receipt names.
    const containing = confirmed(db).filter((b) => b.tree_layers[0].includes(buildMerkleTree([receipt.receipt_hash], { v2: true }).root));
    expect(containing.map((b) => b.batch_id)).toEqual(
      confirmed(db).filter((b) => b.batch_id === receipt.anchor_batch_id).map((b) => b.batch_id),
    );
    for (const batch of containing) {
      expect(verifyMerkleProof(receipt.receipt_hash, receipt.merkle_proof, batch.merkle_root, { v2: true })).toBe(true);
    }
  }
}

beforeEach(() => {
  chain.signer = true;
  chain.mined.length = 0;
  chain.next.length = 0;
});

describe('a batch whose on-chain step failed', () => {
  it('is published by the next run, with the same root and the same receipts', async () => {
    const db = database(3);
    chain.next.push('refused');
    await expect(run(db)).rejects.toThrow(/insufficient funds/);
    expect(confirmed(db)).toHaveLength(0);
    const [batch] = db.batches;

    const result = await run(db);

    expect(result.status).toBe('no_receipts');
    expect(result.retried).toMatchObject({ batch_id: batch.batch_id, merkle_root: batch.merkle_root, receipts_anchored: 3 });
    expect(db.batches).toHaveLength(1);
    expect(chain.mined).toHaveLength(1);
    expect(db.receipts.every((r) => r.anchor_batch_id === batch.batch_id)).toBe(true);
    expectSound(db);

    // Once confirmed it is left alone.
    expect(await run(db)).toEqual({ status: 'no_receipts', message: expect.any(String) });
    expect(chain.mined).toHaveLength(1);
  });

  it('holds back new receipts until it succeeds, so an outage leaves one batch waiting', async () => {
    const db = database(2);
    chain.next.push('refused');
    await expect(run(db)).rejects.toThrow();
    db.addReceipts(2);
    chain.next.push('refused');
    await expect(run(db)).rejects.toThrow();
    expect(db.batches).toHaveLength(1);
    expect(db.receipts.filter((r) => r.anchor_batch_id === null)).toHaveLength(2);

    const result = await run(db);

    expect(result.status).toBe('anchored');
    expect(result.receipts_anchored).toBe(2);
    expect(result.retried.receipts_anchored).toBe(2);
    expect(result.retried.batch_id).not.toBe(result.batch_id);
    expect(confirmed(db)).toHaveLength(2);
    expectSound(db);
  });

  it.each([
    ['the answer to sending it was lost', 'answer lost'],
    ['waiting for it timed out', 'timeout'],
    ['it was reverted', 'reverted'],
    ['another transaction took its place', 'replaced'],
  ] as const)('is not called anchored when %s', async (_name, outcome) => {
    const db = database(2);
    chain.next.push(outcome);
    await expect(run(db)).rejects.toThrow(/Failed to anchor on Base L2/);
    expect(confirmed(db)).toHaveLength(0);

    await run(db);

    // The same root may be on chain twice. The one on record is the confirmed one.
    expect(chain.mined).toHaveLength(2);
    expect(chain.mined[1].data).toBe(chain.mined[0].data);
    expect(confirmed(db)[0].transaction_hash).toBe(chain.mined[1].hash);
    expectSound(db);
  });

  it('is published again when its transaction could not be recorded', async () => {
    const db = database(2);
    db.fail.confirm = true;
    await expect(run(db)).rejects.toThrow(/DB confirm failed/);
    expect(confirmed(db)).toHaveLength(0);

    await run(db);

    expect(chain.mined[1].data).toBe(chain.mined[0].data);
    expect(confirmed(db)).toHaveLength(1);
    expectSound(db);
  });

  it('gets its anchor time when it is confirmed, not when it was made', async () => {
    const db = database(1);
    chain.next.push('refused');
    await expect(run(db)).rejects.toThrow();
    db.batches[0].created_at = '2026-12-01T00:00:00.000Z';
    const before = Date.now();
    await run(db);
    expect(Date.parse(confirmed(db)[0].created_at)).toBeGreaterThanOrEqual(before);
  });

  it('is taken in order of age', async () => {
    const db = database(1);
    chain.next.push('refused');
    await expect(run(db)).rejects.toThrow();
    // A second one, as earlier versions of the job left behind.
    const older = { ...db.batches[0], batch_id: 'batch_older', created_at: 't000000', tree_layers: [['x']] };
    db.batches.push(older);
    db.receipts.push({ receipt_id: 'old', receipt_hash: 'old', created_at: 't0', anchor_batch_id: 'batch_older', merkle_proof: [] });
    expect((await run(db)).retried.batch_id).toBe('batch_older');
    expect((await run(db)).retried.batch_id).toBe(db.batches[0].batch_id);
  });
});

describe('a batch without all its receipts', () => {
  it('is never published when the assignment failed, and its receipts go into the next batch', async () => {
    const db = database(2);
    db.fail.claim = 'before';
    await expect(run(db)).rejects.toThrow(/claim failed/);

    expect((await run(db)).status).toBe('anchored');

    expect(db.batches).toHaveLength(2);
    expect(confirmed(db)).toHaveLength(1);
    expect(chain.mined).toHaveLength(1);
    await run(db);
    expect(chain.mined).toHaveLength(1);
    expectSound(db);
  });

  it('is published by the next run when only the answer to the assignment was lost', async () => {
    const db = database(2);
    db.fail.claim = 'after';
    await expect(run(db)).rejects.toThrow(/claim failed/);
    expect((await run(db)).retried.batch_id).toBe(db.batches[0].batch_id);
    expect(db.batches).toHaveLength(1);
    expectSound(db);
  });

  it('is not published when another batch took some of them first', async () => {
    const db = database(3);
    const claim = db.client.rpc;
    db.client.rpc = async (name, args) => {
      db.receipts[0].anchor_batch_id = 'batch_other';
      return claim(name, args);
    };
    await expect(run(db)).rejects.toThrow(/claim incomplete/);
    expect(chain.mined).toHaveLength(0);

    // It cannot be published later either, and it does not stop new receipts.
    db.client.rpc = claim;
    db.addReceipts(1);
    const result = await run(db);
    expect(result.retried).toBeUndefined();
    expect(result.receipts_anchored).toBe(1);
    expect(confirmed(db)).toHaveLength(1);
  });
});

describe('batches that are not retried', () => {
  it('with no receipts at all, whatever their row says', async () => {
    const db = database(0);
    db.batches.push({ batch_id: 'empty', merkle_root: 'r', merkle_alg: 'EP-MERKLE-v2', leaf_count: 0, transaction_hash: null, skipped_onchain: false, created_at: 't1' });
    expect((await run(db)).retried).toBeUndefined();
    expect(chain.mined).toHaveLength(0);
  });

  it('skipped outside production, because no wallet is configured', async () => {
    const db = database(1);
    chain.signer = false;
    expect((await run(db)).skipped_onchain).toBe(true);
    chain.signer = true;
    expect(await run(db)).toEqual({ status: 'no_receipts', message: expect.any(String) });
    expect(chain.mined).toHaveLength(0);
  });

  it('of the older Merkle format, which verification refuses', async () => {
    const db = database(0);
    db.batches.push({ batch_id: 'v1', merkle_root: 'r', merkle_alg: 'EP-MERKLE-v1', leaf_count: 1, transaction_hash: null, skipped_onchain: false, created_at: 't1' });
    db.receipts.push({ receipt_id: 'old', receipt_hash: 'h', created_at: 't0', anchor_batch_id: 'v1' });
    expect((await run(db)).retried).toBeUndefined();
    expect(chain.mined).toHaveLength(0);
  });
});

it('does not publish the same batch from two runs at once', async () => {
  const db = database(2);
  chain.next.push('refused');
  await expect(run(db)).rejects.toThrow();

  const results = await Promise.all([run(db), run(db)]);

  expect(results.filter((r) => r.status === 'already_running')).toHaveLength(1);
  expect(chain.mined).toHaveLength(1);
  expectSound(db);
});
