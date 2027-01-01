// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

export const labelText = (labels: Record<string, string> | undefined) =>
  Object.entries(labels || {})
    .map(([k, v]) => `${k}=${v}`)
    .sort()
    .join(', ');

/** "tier=edge, rack=r1" to an object; null when a part is not name=value. */
export function parseLabels(text: string): Record<string, string> | null {
  const out: Record<string, string> = {};
  for (const part of text.split(',').map((x) => x.trim()).filter(Boolean)) {
    const at = part.indexOf('=');
    if (at < 1 || at === part.length - 1) return null;
    out[part.slice(0, at).trim()] = part.slice(at + 1).trim();
  }
  return out;
}
