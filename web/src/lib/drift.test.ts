// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import { driftTone, sectionText, stateText } from './drift';

describe('drift', () => {
  it('never paints a simulated state as confirmed', () => {
    expect(driftTone('simulated')).not.toBe('ok');
    expect(driftTone('unknown')).not.toBe('ok');
    expect(driftTone('in-sync')).toBe('ok');
  });

  it('leaves unset values out', () => {
    expect(stateText({ stage: 'shadow', revision: null, applied_revision: 0 })).toBe('stage shadow · applied revision 0');
    expect(stateText([{ name: 'fw' }])).toBe('fw');
  });

  it('summarizes a configuration section', () => {
    expect(sectionText({ create: [1], update: [], unchanged: 2, only_here: ['a'] })).toBe('1 to create, 0 to change, 2 unchanged, 1 only on this server');
  });
});
