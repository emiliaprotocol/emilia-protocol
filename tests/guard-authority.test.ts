// SPDX-License-Identifier: Apache-2.0
// #5 Authority registry — credentials prove control; authorities prove permission.

import { describe, it, expect } from 'vitest';
import { evaluateAuthority, resolveGuardAuthority } from '../lib/guard-authority.js';

// Chainable mock matching resolveGuardAuthority's query:
// .from().select().eq().eq().eq().limit() -> Promise<{ data, error }>
function mockClient({ data = null, error = null, onSelect } = {}) {
  const result = Promise.resolve({ data, error });
  const chain = {
    select: (columns) => {
      onSelect?.(columns);
      return chain;
    },
    eq: () => chain,
    order: () => chain,
    limit: () => result,
  };
  return { from: () => chain };
}

const NOW = '2026-06-23T12:00:00.000Z';
const active = {
  authority_id: 'auth_1',
  role: 'controller',
  assurance_class: 'A',
  status: 'active',
  valid_from: '2026-01-01T00:00:00.000Z',
  valid_to: '2026-12-31T00:00:00.000Z',
  revoked_at: null,
  organization_id: 'org_1',
  action_scopes: null,
};

describe('evaluateAuthority — fail closed unless a valid authority proves permission', () => {
  it('authorizes a valid, in-window, in-role, sufficient-assurance record', () => {
    const r = evaluateAuthority(active, { role: 'controller', at: NOW, requiredAssurance: 'A' });
    expect(r.authorized).toBe(true);
    expect(r.assurance_class).toBe('A');
    expect(r.role).toBe('controller');
  });

  it('fails closed when no authority record exists (e.g. wrong org → no row)', () => {
    expect(evaluateAuthority(null, { role: 'controller', at: NOW }).authorized).toBe(false);
    expect(evaluateAuthority(null, {}).reason).toBe('no_active_authority');
  });

  it('rejects a revoked authority', () => {
    const r = evaluateAuthority({ ...active, revoked_at: '2026-06-01T00:00:00.000Z' }, { role: 'controller', at: NOW });
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('authority_revoked');
  });

  it('rejects an expired authority', () => {
    const r = evaluateAuthority({ ...active, valid_to: '2026-03-01T00:00:00.000Z' }, { role: 'controller', at: NOW });
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('authority_expired');
  });

  it('rejects the wrong role', () => {
    const r = evaluateAuthority(active, { role: 'supervisor', at: NOW });
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('wrong_role');
  });

  it('rejects insufficient assurance (C cannot satisfy a Class-A requirement)', () => {
    const r = evaluateAuthority({ ...active, assurance_class: 'C' }, { role: 'controller', at: NOW, requiredAssurance: 'A' });
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('insufficient_assurance');
  });

  it('rejects a non-active status', () => {
    expect(evaluateAuthority({ ...active, status: 'retired' }, { at: NOW }).reason).toBe('authority_retired');
  });

  it('rejects an action omitted from a present authority scope', () => {
    const r = evaluateAuthority(
      { ...active, action_scopes: ['payment.release'] },
      { actionType: 'policy_rollout', at: NOW },
    );
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('action_not_in_scope');
  });

  it('preserves unscoped authority behavior unless the caller requires an explicit scope', () => {
    const r = evaluateAuthority(active, { actionType: 'policy_rollout', at: NOW });
    expect(r.authorized).toBe(true);
  });

  it('rejects an unscoped authority when the caller requires an explicit scope', () => {
    const r = evaluateAuthority(active, {
      actionType: 'policy_rollout',
      requireExplicitScope: true,
      at: NOW,
    });
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('explicit_scope_required');
  });

  it('fails closed when strict scope evaluation has no action type', () => {
    const r = evaluateAuthority(
      { ...active, action_scopes: ['policy_rollout'] },
      { requireExplicitScope: true, at: NOW },
    );
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('action_type_required');
  });

  it('accepts one of the allowed roles and precisely rejects a role outside the set', () => {
    expect(evaluateAuthority(
      { ...active, role: 'control_plane_approver' },
      { allowedRoles: ['policy_admin', 'control_plane_approver'], at: NOW },
    ).authorized).toBe(true);

    const rejected = evaluateAuthority(
      active,
      { allowedRoles: ['policy_admin', 'control_plane_approver'], at: NOW },
    );
    expect(rejected.authorized).toBe(false);
    expect(rejected.reason).toBe('role_not_allowed');
  });
});

describe('evaluateAuthority — a grant covers amounts up to its ceiling, in its currency', () => {
  const capped = { ...active, max_amount_usd: 250.5, currency: 'USD' };
  const decide = (record, amount, currency = 'USD') => {
    const { authorized, reason, amount_refused: byAmount = false } = evaluateAuthority(record, { at: NOW, amount, currency });
    return { authorized, reason, byAmount };
  };

  it.each([0, 1, 250, '250.49', '250.5', 250.5])('covers %s', (amount) => {
    expect(decide(capped, amount)).toEqual({ authorized: true, reason: 'ok', byAmount: false });
  });

  it.each([251, '250.51', '250.500001', 250.51, 82_000, '82000.5', Number.MAX_SAFE_INTEGER])('does not cover %s', (amount) => {
    expect(decide(capped, amount)).toEqual({ authorized: false, reason: 'over_ceiling', byAmount: true });
  });

  it.each([
    undefined, null, '', '250', '-1.5', '1e2', '1.5e1', ' 1.5', '0x1.8', 'NaN', -1, NaN, Infinity, true, [1], {},
  ])('does not cover %j, which is no amount a signed action carries', (amount) => {
    expect(decide(capped, amount)).toEqual({ authorized: false, reason: 'amount_or_ceiling_unprovable', byAmount: true });
  });

  it.each([
    ['EUR', 'USD', 'currency_mismatch'],
    ['usd', 'USD', 'currency_mismatch'],
    ['USD', 'EUR', 'currency_mismatch'],
    ['USD', null, 'ok'],
    ['EUR', null, 'currency_mismatch'],
    [undefined, 'USD', 'amount_or_ceiling_unprovable'],
    ['', 'USD', 'amount_or_ceiling_unprovable'],
  ])('compares %s with a ceiling in %s: %s', (currency, ceilingCurrency, reason) => {
    const record = { ...capped, currency: ceilingCurrency };
    expect(evaluateAuthority(record, { at: NOW, amount: 100, currency }).reason).toBe(reason);
  });

  it.each(['250.50', 'NaN', -1, Infinity])('reads a ceiling of %s as the database returns it', (ceiling) => {
    expect(decide({ ...capped, max_amount_usd: ceiling }, 1).reason)
      .toBe(ceiling === '250.50' ? 'ok' : 'amount_or_ceiling_unprovable');
  });

  it('asks nothing about amounts of a grant without a ceiling', () => {
    for (const record of [active, { ...active, max_amount_usd: null, currency: 'USD' }]) {
      expect(evaluateAuthority(record, { at: NOW }).reason).toBe('ok');
      expect(decide(record, 5_000_000, 'EUR').reason).toBe('ok');
    }
  });

  it('gives any other reason first', () => {
    expect(decide({ ...capped, revoked_at: NOW }, 82_000)).toEqual({ authorized: false, reason: 'authority_revoked', byAmount: false });
    expect(evaluateAuthority({ ...capped, assurance_class: 'C' }, { at: NOW, requiredAssurance: 'A', amount: 82_000, currency: 'USD' }).reason)
      .toBe('insufficient_assurance');
  });
});

describe('resolveGuardAuthority — missing/empty/bad authority never resolves authorized (regression)', () => {
  const ctx = { organizationId: 'org_1', approverId: 'ep:approver:x', requiredAssurance: 'A', at: NOW };

  it('fails closed when the authorities table is MISSING (SQLSTATE 42P01)', async () => {
    const r = await resolveGuardAuthority(mockClient({ error: { code: '42P01', message: 'relation "authorities" does not exist' } }), ctx);
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('authority_lookup_failed');
  });

  it('fails closed when the table is EMPTY (no row for this approver/org)', async () => {
    const r = await resolveGuardAuthority(mockClient({ data: [] }), ctx);
    expect(r.authorized).toBe(false);
    expect(r.reason).toBe('no_active_authority');
  });

  it('fails closed on a BAD row (revoked)', async () => {
    const r = await resolveGuardAuthority(mockClient({ data: [{ ...active, revoked_at: '2026-06-01T00:00:00.000Z' }] }), ctx);
    expect(r.authorized).toBe(false);
  });

  it('fails closed when org or approver is missing (never queries)', async () => {
    expect((await resolveGuardAuthority(mockClient(), { approverId: 'x' })).reason).toBe('missing_authority_subject');
    expect((await resolveGuardAuthority(mockClient(), { organizationId: 'o' })).reason).toBe('missing_authority_subject');
  });

  it('authorizes a valid, active, in-window, sufficient-assurance row', async () => {
    const r = await resolveGuardAuthority(mockClient({ data: [active] }), { ...ctx, role: 'controller' });
    expect(r.authorized).toBe(true);
  });

  it('selects action_scopes and applies strict action and role requirements', async () => {
    let selectedColumns = '';
    const r = await resolveGuardAuthority(mockClient({
      data: [{
        ...active,
        role: 'control_plane_approver',
        action_scopes: ['policy_rollout'],
      }],
      onSelect: (columns) => {
        selectedColumns = columns;
      },
    }), {
      ...ctx,
      actionType: 'policy_rollout',
      requireExplicitScope: true,
      allowedRoles: ['policy_admin', 'control_plane_approver'],
    });

    // The decision reads these; a row without them would look unlimited.
    expect(selectedColumns.split(',').map((column) => column.trim()))
      .toEqual(expect.arrayContaining(['action_scopes', 'max_amount_usd', 'currency']));
    expect(r.authorized).toBe(true);
  });

  it('skips an obsolete grant and accepts a later qualifying authority row', async () => {
    const r = await resolveGuardAuthority(mockClient({
      data: [
        { ...active, authority_id: 'old', action_scopes: ['other_action'] },
        {
          ...active,
          authority_id: 'rollout',
          role: 'policy_admin',
          action_scopes: ['policy_rollout'],
        },
      ],
    }), {
      ...ctx,
      actionType: 'policy_rollout',
      requireExplicitScope: true,
      allowedRoles: ['policy_admin', 'control_plane_approver'],
    });

    expect(r).toMatchObject({
      authorized: true,
      authority_id: 'rollout',
      role: 'policy_admin',
    });
  });
});
