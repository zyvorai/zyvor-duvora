// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import { labelText, parseLabels } from './labels';

describe('labels', () => {
  it('parses and prints', () => {
    expect(parseLabels(' tier=edge, rack=r1 ')).toEqual({ tier: 'edge', rack: 'r1' });
    expect(parseLabels('')).toEqual({});
    expect(labelText({ tier: 'edge', rack: 'r1' })).toBe('rack=r1, tier=edge');
  });

  it('rejects a part without a value', () => {
    expect(parseLabels('tier')).toBeNull();
    expect(parseLabels('tier=')).toBeNull();
  });
});
