// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import type { AuditVerification } from '../types';

/** "?q=…" for the non-empty filters; a date in `until` includes that whole UTC day. */
export function auditQuery(filters: Record<string, string>, before: number | null): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (!value) continue;
    if (key === 'since') params.set(key, `${value}T00:00:00Z`);
    else if (key === 'until') params.set(key, `${value}T23:59:59Z`);
    else params.set(key, value);
  }
  if (before) params.set('before', String(before));
  const text = params.toString();
  return text ? `?${text}` : '';
}

export function verdictText(v: AuditVerification): string {
  if (!v.ok) return `The chain breaks at event ${v.problem?.seq}: ${v.problem?.reason}.`;
  const pruned = v.pruned_through ? ` Events up to ${v.pruned_through} were removed by retention.` : '';
  return `${v.checked} retained events verified.${pruned}`;
}
