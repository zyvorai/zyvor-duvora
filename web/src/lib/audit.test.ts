// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import { auditQuery, verdictText } from './audit';

describe('audit', () => {
  it('builds a query from the filled filters only', () => {
    expect(auditQuery({ q: '', actor: '' }, null)).toBe('');
    expect(auditQuery({ action: 'plan.', until: '2027-01-02' }, 7)).toBe('?action=plan.&until=2027-01-02T23%3A59%3A59Z&before=7');
  });

  it('says where a chain breaks', () => {
    const base = { checked: 3, head: null, pruned_through: null };
    expect(verdictText({ ...base, ok: true, problem: null })).toBe('3 retained events verified.');
    expect(verdictText({ ...base, ok: false, problem: { seq: 9, reason: 'changed' } })).toBe('The chain breaks at event 9: changed.');
  });
});
