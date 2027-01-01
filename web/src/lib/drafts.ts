// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

const text = (v: unknown) => (v === undefined || v === null ? 'not set' : typeof v === 'object' ? JSON.stringify(v) : String(v));

/** The fields a draft would change, as readable before and after values. A new object lists every field. */
export function changedFields(before: Record<string, unknown> | null, after: Record<string, unknown>) {
  const keys = new Set([...Object.keys(before || {}), ...Object.keys(after)]);
  return [...keys]
    .filter((k) => k !== 'id' && k !== 'digest' && JSON.stringify(before?.[k]) !== JSON.stringify(after[k]))
    .sort()
    .map((field) => ({ field, before: before ? text(before[field]) : 'new', after: text(after[field]) }));
}
