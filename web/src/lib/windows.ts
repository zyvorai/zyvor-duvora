// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import type { MaintenanceWindow, Plan } from '../types';

export const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

export function scheduleText(w: Pick<MaintenanceWindow, 'weekly' | 'start' | 'end'>): string {
  if (w.weekly) return `${w.weekly.days.join(', ')} ${w.weekly.start}–${w.weekly.end} UTC`;
  return `once, ${w.start} to ${w.end}`;
}

/** Devices in a plan whose maintenance windows are all closed. */
export function closedDevices(plan: Pick<Plan, 'windows'> | null | undefined): string[] {
  return Object.entries(plan?.windows || {})
    .filter(([, s]) => !s.open)
    .map(([id]) => id)
    .sort();
}
