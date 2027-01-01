// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import { changedFields } from './drafts';

describe('changedFields', () => {
  it('lists only what differs', () => {
    expect(changedFields({ id: 'a', threshold: 80, enabled: true }, { id: 'a', threshold: 75, enabled: true })).toEqual([
      { field: 'threshold', before: '80', after: '75' },
    ]);
  });

  it('marks a new object and never shows a missing value as zero', () => {
    expect(changedFields(null, { hours: 4 })).toEqual([{ field: 'hours', before: 'new', after: '4' }]);
    expect(changedFields({ note: 'x' }, {})).toEqual([{ field: 'note', before: 'x', after: 'not set' }]);
  });
});
