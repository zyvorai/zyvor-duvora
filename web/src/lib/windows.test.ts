// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import { closedDevices, scheduleText } from './windows';

describe('maintenance windows', () => {
  it('describes a weekly and a one-off schedule', () => {
    expect(scheduleText({ weekly: { days: ['sat'], start: '22:00', end: '02:00' } })).toBe('sat 22:00–02:00 UTC');
    expect(scheduleText({ start: 'a', end: 'b' })).toBe('once, a to b');
  });

  it('lists only devices whose windows are closed', () => {
    expect(closedDevices({ windows: { b: { open: false, windows: ['w'] }, a: { open: true, windows: ['w'] } } })).toEqual(['b']);
    expect(closedDevices(null)).toEqual([]);
  });
});
