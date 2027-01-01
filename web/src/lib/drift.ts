// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import type { Tone } from '../components/kit';
import type { DriftStatus } from '../types';

// Simulated is informational, never the green of an observed match.
export const driftTone = (status: DriftStatus): Tone =>
  ({ drift: 'bad', unknown: 'warn', 'in-sync': 'ok', simulated: 'info', none: 'idle' })[status] as Tone;

/** A compact "key value" line for a desired or observed record; unset values are left out. */
export function stateText(value: unknown): string {
  if (Array.isArray(value)) return value.map((x) => (x && typeof x === 'object' ? String((x as { name?: string }).name) : String(x))).join(', ');
  return Object.entries((value || {}) as Record<string, unknown>)
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k.replace(/_/g, ' ')} ${Array.isArray(v) ? v.length : String(v)}`)
    .join(' · ');
}

/** "2 to create, 1 to change" for one section of a configuration diff. */
export function sectionText(c: { create: unknown[]; update: unknown[]; unchanged: number; only_here: string[] }): string {
  return `${c.create.length} to create, ${c.update.length} to change, ${c.unchanged} unchanged, ${c.only_here.length} only on this server`;
}
