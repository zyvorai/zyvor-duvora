// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import type { ReactNode } from 'react';

/**
 * One line drawing per page, shown large and faint beside the page title.
 * All share a 48 x 48 grid, a 1.6 stroke and round joins so the set reads as
 * one family. Decorative: hidden from assistive tech.
 */
const ART: Record<string, ReactNode> = {
  overview: (
    <>
      <rect x="6" y="6" width="15" height="15" rx="4" />
      <rect x="27" y="6" width="15" height="15" rx="4" />
      <rect x="6" y="27" width="15" height="15" rx="4" />
      <rect x="27" y="27" width="15" height="15" rx="4" />
      <rect x="31" y="31" width="7" height="7" rx="2" />
    </>
  ),
  devices: (
    <>
      <rect x="12" y="12" width="24" height="24" rx="5" />
      <rect x="19" y="19" width="10" height="10" rx="2.5" />
      <path d="M18 6v6M24 6v6M30 6v6M18 36v6M24 36v6M30 36v6M6 18h6M6 24h6M6 30h6M36 18h6M36 24h6M36 30h6" />
    </>
  ),
  topology: (
    <>
      <circle cx="24" cy="10" r="5" />
      <circle cx="10" cy="36" r="5" />
      <circle cx="38" cy="36" r="5" />
      <path d="M21.5 14.5 12.5 31.5M26.5 14.5l9 17M15 36h18" />
    </>
  ),
  telemetry: (
    <>
      <path d="M4 26h9l5-14 8 24 5-14h13" />
    </>
  ),
  services: (
    <>
      <path d="m24 6 18 9-18 9-18-9z" />
      <path d="m6 24 18 9 18-9M6 33l18 9 18-9" />
    </>
  ),
  isolation: (
    <>
      <path d="M24 5 8 11v11c0 10 7 17 16 21 9-4 16-11 16-21V11z" />
      <rect x="18" y="21" width="12" height="9" rx="2.5" />
      <path d="M20.5 21v-3a3.5 3.5 0 0 1 7 0v3" />
    </>
  ),
  steering: (
    <>
      <path d="M6 24h12M18 24l12-12h12M18 24l12 12h12" />
      <path d="m37 7 5 5-5 5M37 31l5 5-5 5" />
    </>
  ),
  operations: (
    <>
      <circle cx="24" cy="24" r="17" />
      <path d="M24 13v11l7 5" />
    </>
  ),
  'ai-traffic': (
    <>
      <path d="M22 5c1.2 8 3 10 11 11-8 1-9.800 3-11 11-1.200-8-3-10-11-11 8-1 9.800-3 11-11z" />
      <path d="M36 28c.6 4 1.500 5 5.500 5.500-4 .5-4.900 1.500-5.500 5.500-.6-4-1.500-5-5.500-5.500 4-.5 4.900-1.500 5.500-5.500zM8 32h12M8 39h8" />
    </>
  ),
  threats: (
    <>
      <path d="M24 6 4 41h40z" />
      <path d="M24 19v11" />
      <circle cx="24" cy="35" r="1" />
    </>
  ),
  playbooks: (
    <>
      <path d="m7 13 3 3 5-6M7 27l3 3 5-6" />
      <path d="M22 13h20M22 27h20M22 38h14" />
      <rect x="5" y="34" width="8" height="8" rx="2" />
    </>
  ),
  agents: (
    <>
      <rect x="9" y="16" width="30" height="22" rx="7" />
      <path d="M24 16v-7M20 9h8" />
      <circle cx="18" cy="27" r="2" />
      <circle cx="30" cy="27" r="2" />
      <path d="M19 33h10" />
    </>
  ),
  incidents: (
    <>
      <path d="M12 34V22a12 12 0 0 1 24 0v12l3 4H9z" />
      <path d="M20 42a4 4 0 0 0 8 0" />
    </>
  ),
  insights: (
    <>
      <path d="M6 40V8M6 40h36" />
      <path d="m12 32 9-10 7 6 12-16" />
      <path d="M34 12h6v6" />
    </>
  ),
  'alert-rules': (
    <>
      <path d="M8 14h32M8 24h32M8 34h32" />
      <circle cx="17" cy="14" r="4" />
      <circle cx="32" cy="24" r="4" />
      <circle cx="21" cy="34" r="4" />
    </>
  ),
  scorecard: (
    <>
      <path d="M6 34a18 18 0 1 1 36 0" />
      <path d="m24 34 8-11" />
      <circle cx="24" cy="34" r="2.500" />
    </>
  ),
  report: (
    <>
      <path d="M12 5h17l9 9v29H12z" />
      <path d="M29 5v9h9M18 24h14M18 31h14M18 38h8" />
    </>
  ),
  audit: (
    <>
      <path d="M10 6h20l8 8v10M10 6v36h14" />
      <path d="M30 6v8h8M16 18h8M16 25h6" />
      <circle cx="34" cy="34" r="7" />
      <path d="m39 39 5 5" />
    </>
  ),
  users: (
    <>
      <circle cx="18" cy="16" r="6" />
      <path d="M6 40c0-7 5-12 12-12s12 5 12 12" />
      <circle cx="34" cy="18" r="4.500" />
      <path d="M33 29c6-1 11 3 11 10" />
    </>
  ),
  approvals: (
    <>
      <circle cx="16" cy="16" r="6" />
      <path d="M6 38c0-7 4-11 10-11s10 4 10 11" />
      <path d="M28 20l5 5 9-11" />
    </>
  ),
  maintenance: (
    <>
      <circle cx="24" cy="24" r="17" />
      <path d="M24 13v11l8 5" />
    </>
  ),
  groups: (
    <>
      <rect x="7" y="7" width="15" height="15" rx="4" />
      <rect x="26" y="7" width="15" height="15" rx="4" />
      <rect x="7" y="26" width="15" height="15" rx="4" />
      <circle cx="33.500" cy="33.500" r="7.500" />
    </>
  ),
  drift: (
    <>
      <path d="M7 16h22" />
      <path d="M7 32h22" />
      <circle cx="36" cy="16" r="5" />
      <circle cx="41" cy="32" r="5" />
    </>
  ),
  config: (
    <>
      <rect x="10" y="6" width="28" height="36" rx="5" />
      <path d="M17 16h14M17 24h14M17 32h8" />
    </>
  ),
  capabilities: (
    <>
      <rect x="6" y="9" width="36" height="12" rx="6" />
      <circle cx="35" cy="15" r="3.500" />
      <rect x="6" y="27" width="36" height="12" rx="6" />
      <circle cx="13" cy="33" r="3.500" />
    </>
  ),
};

export default function HeroArt({ page }: { page: string }) {
  const art = ART[page];
  if (!art) return null;
  return (
    <svg className="dv-heroart" viewBox="0 0 48 48" aria-hidden="true" focusable="false">
      {art}
    </svg>
  );
}
