import { describe, it, expect, vi, beforeEach } from 'vitest';
import { checkAbuse, ABUSE_PATTERNS } from '../lib/procedural-justice.js';

// ============================================================================
// Abuse detection tests — verifies checkAbuse queries trust_reports for reports
// ============================================================================

/**
 * Build a mock Supabase client that tracks which table/columns are queried.
 * Returns configurable count or data results.
 */
function mockSupabase({ count = 0, data = [] } = {}) {
  const queries = [];

  const chainable = (tableName) => {
    const query = { table: tableName, filters: {} };
    queries.push(query);

    const chain = {
      select: (cols, opts) => {
        query.selectCols = cols;
        query.selectOpts = opts;
        // If head:true (count query), resolve with { count }
        if (opts?.head) {
          query.isCount = true;
        }
        return chain;
      },
      eq: (col, val) => {
        query.filters[col] = val;
        return chain;
      },
      gte: (col, val) => {
        query.filters[`${col}__gte`] = val;
        return chain;
      },
      in: (col, vals) => {
        query.filters[`${col}__in`] = vals;
        return chain;
      },
      limit: (n) => {
        query.limit = n;
        return chain;
      },
      single: () => {
        return { data: data[0] || null };
      },
      // The entity or the receipt that the check looks up.
      maybeSingle: async () => ({ data: { id: 'internal-id', entity_id: 'subject', submitted_by: 'submitter' } }),
      then: (resolve) => {
        if (query.isCount) {
          resolve({ count, data: null });
        } else {
          resolve({ data, count: data.length });
        }
      },
    };

    // Make chain thenable so await works
    chain[Symbol.toStringTag] = 'Promise';

    return chain;
  };

  const client = {
    from: (tableName) => chainable(tableName),
    _queries: queries,
  };

  return client;
}

// ============================================================================
// 1. Report abuse detection queries trust_reports, not disputes
// ============================================================================

describe('checkAbuse for reports', () => {
  it('queries trust_reports table (not disputes) for report abuse checks', async () => {
    const supabase = mockSupabase({ count: 0 });

    await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    // All queries should target trust_reports, never disputes
    const tables = supabase._queries.map(q => q.table);
    expect(tables).not.toContain('disputes');
    expect(tables).toContain('trust_reports');
  });

  it('uses report_type filter (not reason) when checking trust_reports', async () => {
    const supabase = mockSupabase({ count: 0 });

    await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    const query = supabase._queries.find(q => q.filters.report_type);
    expect(query).toMatchObject({ table: 'trust_reports', filters: { report_type: 'fraudulent_entity' } });
    expect(query.filters).not.toHaveProperty('reason');
  });

  it('looks up the public id and compares the internal one', async () => {
    const supabase = mockSupabase({ count: 0 });

    await checkAbuse(supabase, 'report', { entity_id: 'entity-123', report_type: 'other', reporter_ip_hash: 'abc' });

    const [lookup, identical, flooding, brigading] = supabase._queries;
    expect(lookup).toMatchObject({ table: 'entities', filters: { entity_id: 'entity-123' } });
    expect(identical.filters).toMatchObject({ entity_id: 'internal-id', report_type: 'other', reporter_ip_hash: 'abc' });
    expect(flooding.filters).not.toHaveProperty('entity_id');
    expect(brigading.filters).toMatchObject({ entity_id: 'internal-id' });
  });

  it('does not use reporter_ip column (trust_reports does not have it)', async () => {
    const supabase = mockSupabase({ count: 0 });

    await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    for (const query of supabase._queries) {
      expect(query.filters).not.toHaveProperty('reporter_ip');
    }
  });

  it('uses reporter_ip_hash for IP-based throttling', async () => {
    const supabase = mockSupabase({ count: 0 });

    await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    // One of the queries should filter on reporter_ip_hash
    const ipHashQuery = supabase._queries.find(q => q.filters.reporter_ip_hash);
    expect(ipHashQuery).toBeDefined();
    expect(ipHashQuery.filters.reporter_ip_hash).toBe('abcdef1234567890');
  });
});

// ============================================================================
// 2. Throttling thresholds
// ============================================================================

describe('checkAbuse throttling thresholds for reports', () => {
  it('allows reports under the repeated_identical_reports threshold', async () => {
    const supabase = mockSupabase({ count: ABUSE_PATTERNS.repeated_identical_reports.threshold - 1 });

    const result = await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    expect(result.allowed).toBe(true);
  });

  it('blocks when repeated_identical_reports threshold is met', async () => {
    const supabase = mockSupabase({ count: ABUSE_PATTERNS.repeated_identical_reports.threshold });

    const result = await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    expect(result.allowed).toBe(false);
    expect(result.pattern).toBe('repeated_identical_reports');
    expect(result.action).toBe('rate_limit');
  });

  it('flags brigading for the operator and refuses nothing', async () => {
    // The first two queries count what this address sent: under both limits.
    // The third (brigading) counts what everybody sent: at the threshold.
    let callCount = 0;
    const supabase = {
      from: (table) => {
        const query = {
          select: () => query,
          eq: () => query,
          gte: () => query,
          maybeSingle: async () => ({ data: { id: 'internal-id' } }),
          then: (resolve) => {
            callCount++;
            const count = callCount <= 2
              ? ABUSE_PATTERNS.repeated_identical_reports.threshold - 1
              : ABUSE_PATTERNS.brigading.threshold;
            resolve({ count, data: null });
          },
        };
        query[Symbol.toStringTag] = 'Promise';
        return query;
      },
    };

    const result = await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    expect(result).toEqual({ allowed: true, pattern: 'brigading', action: 'flag_for_review' });
  });
});

// ============================================================================
// 3. IP hash throttling
// ============================================================================

describe('checkAbuse IP hash flooding for reports', () => {
  it('blocks when IP hash flooding threshold is met', async () => {
    // First query (repeated) under threshold, second (IP flooding) at threshold
    let callCount = 0;
    const supabase = {
      from: (table) => {
        const query = {
          select: () => query,
          eq: () => query,
          gte: () => query,
          maybeSingle: async () => ({ data: { id: 'internal-id' } }),
          then: (resolve) => {
            callCount++;
            const count = callCount === 1 ? 0 : ABUSE_PATTERNS.ip_report_flooding.threshold;
            resolve({ count, data: null });
          },
        };
        query[Symbol.toStringTag] = 'Promise';
        return query;
      },
    };

    const result = await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      reporter_ip_hash: 'abcdef1234567890',
    });

    expect(result.allowed).toBe(false);
    expect(result.pattern).toBe('ip_report_flooding');
    expect(result.action).toBe('rate_limit');
  });

  it('skips IP hash check when reporter_ip_hash is not provided', async () => {
    const supabase = mockSupabase({ count: 0 });

    const result = await checkAbuse(supabase, 'report', {
      entity_id: 'entity-123',
      report_type: 'fraudulent_entity',
      // no reporter_ip_hash
    });

    expect(result.allowed).toBe(true);
    // Should not query for reporter_ip_hash
    const ipHashQuery = supabase._queries.find(q => q.filters.reporter_ip_hash);
    expect(ipHashQuery).toBeUndefined();
  });
});

// ============================================================================
// 4. Dispute abuse detection still works (regression)
// ============================================================================

describe('checkAbuse for disputes (regression)', () => {
  it('still queries disputes table for dispute type', async () => {
    const supabase = mockSupabase({ count: 0 });

    await checkAbuse(supabase, 'dispute', {
      filer_entity_id: 'subject',
      receipt_id: 'receipt-1',
    });

    const tables = supabase._queries.map(q => q.table);
    expect(tables).toContain('disputes');
    expect(tables).not.toContain('trust_reports');
  });

  it.each([
    ['subject', 'submitter'],
    ['submitter', 'subject'],
    ['third-party', 'subject'],
  ])('looks for a dispute about the filer by the other side of the receipt: %s and %s', async (filer, otherSide) => {
    const supabase = mockSupabase({ count: 0 });

    await checkAbuse(supabase, 'dispute', { filer_entity_id: filer, receipt_id: 'receipt-1' });

    const [lookup, flooding, retaliation] = supabase._queries;
    expect(lookup).toMatchObject({ table: 'receipts', filters: { receipt_id: 'receipt-1' } });
    expect(flooding).toMatchObject({ table: 'disputes', filters: { filed_by: filer } });
    expect(retaliation).toMatchObject({ table: 'disputes', filters: { entity_id: filer, filed_by: otherSide } });
  });

  it('allows disputes when under threshold', async () => {
    const supabase = mockSupabase({ count: 0 });

    const result = await checkAbuse(supabase, 'dispute', {
      filer_entity_id: 'subject',
      receipt_id: 'receipt-1',
    });

    expect(result.allowed).toBe(true);
  });
});

// ============================================================================
// 5. ABUSE_PATTERNS configuration
// ============================================================================

describe('ABUSE_PATTERNS configuration', () => {
  it('has ip_report_flooding pattern defined', () => {
    expect(ABUSE_PATTERNS.ip_report_flooding).toBeDefined();
    expect(ABUSE_PATTERNS.ip_report_flooding.threshold).toBeGreaterThan(0);
    expect(ABUSE_PATTERNS.ip_report_flooding.action).toBe('rate_limit');
  });

  it('repeated_identical_reports references trust_reports not disputes', () => {
    expect(ABUSE_PATTERNS.repeated_identical_reports.detection).toContain('trust_reports');
  });

  it('brigading references trust_reports not disputes', () => {
    expect(ABUSE_PATTERNS.brigading.detection).toContain('trust_reports');
  });
});
