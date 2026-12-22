// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useId } from 'react';

/**
 * The Duvora mark: a "D" drawn as a data path around a DPU die. The tile
 * variant carries its own blue gradient so it reads on light and dark; the
 * glyph variant is the bare D and takes its colour from the surrounding text.
 * Keep the geometry in step with web/public/duvora-mark.svg.
 */
export function Logo({ size = 28, variant = 'tile', title }: { size?: number; variant?: 'tile' | 'glyph'; title?: string }) {
  const id = useId().replace(/:/g, '');
  const stroke = variant === 'tile' ? '#ffffff' : 'currentColor';
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role={title ? 'img' : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      focusable="false"
      className="dv-logo"
    >
      {variant === 'tile' && (
        <>
          <defs>
            <linearGradient id={`${id}g`} x1="10" y1="2" x2="54" y2="62" gradientUnits="userSpaceOnUse">
              <stop offset="0" stopColor="#4cb2ff" />
              <stop offset="0.55" stopColor="#0a7aff" />
              <stop offset="1" stopColor="#0750c8" />
            </linearGradient>
            <linearGradient id={`${id}s`} x1="32" y1="0" x2="32" y2="34" gradientUnits="userSpaceOnUse">
              <stop offset="0" stopColor="#ffffff" stopOpacity="0.28" />
              <stop offset="1" stopColor="#ffffff" stopOpacity="0" />
            </linearGradient>
          </defs>
          <rect width="64" height="64" rx="15" fill={`url(#${id}g)`} />
          <rect width="64" height="34" rx="15" fill={`url(#${id}s)`} />
        </>
      )}
      <g transform="translate(1.5 0)">
        <path d="M21 17h10a15 15 0 0 1 0 30H21z" fill="none" stroke={stroke} strokeWidth="6" strokeLinejoin="round" />
        <rect x="28" y="28" width="8" height="8" rx="2" fill={stroke} />
      </g>
    </svg>
  );
}

/** Soft fleet diagram behind the sign-in card and empty states. Decorative only. */
export function FleetArt({ className = '' }: { className?: string }) {
  const nodes: Array<[number, number]> = [
    [90, 120],
    [90, 360],
    [205, 240],
    [810, 120],
    [810, 360],
    [695, 240],
  ];
  const links: Array<[number, number]> = [
    [0, 2],
    [1, 2],
    [3, 5],
    [4, 5],
    [2, 5],
    [0, 1],
    [3, 4],
  ];
  return (
    <svg className={`dv-fleetart ${className}`} viewBox="0 0 900 480" aria-hidden="true" focusable="false" preserveAspectRatio="xMidYMid slice">
      <g className="dv-fleetart__links">
        {links.map(([a, b], i) => (
          <line key={i} x1={nodes[a][0]} y1={nodes[a][1]} x2={nodes[b][0]} y2={nodes[b][1]} />
        ))}
      </g>
      <g className="dv-fleetart__pulses">
        {links.map(([a, b], i) => (
          <circle key={i} r="3.5" style={{ offsetPath: `path("M${nodes[a][0]} ${nodes[a][1]} L${nodes[b][0]} ${nodes[b][1]}")`, animationDelay: `${i * 0.9}s` }} />
        ))}
      </g>
      <g className="dv-fleetart__nodes">
        {nodes.map(([x, y], i) => (
          <g key={i} transform={`translate(${x - 22} ${y - 22})`}>
            <rect width="44" height="44" rx="11" />
            <rect x="16" y="16" width="12" height="12" rx="3" className="die" />
          </g>
        ))}
      </g>
    </svg>
  );
}
