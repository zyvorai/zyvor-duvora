// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import type { ReactNode } from 'react';
import HeroArt from './HeroArt';

export type HeroTint = 'green' | 'amber' | 'purple' | 'red';

export default function PageHero({
  eyebrow,
  title,
  lede,
  tint,
  actions,
  page,
}: {
  eyebrow: string;
  title: string;
  lede: string;
  tint?: HeroTint;
  actions?: ReactNode;
  page?: string;
}) {
  return (
    <div className="page-hero-wrap">
      <header className={tint ? `page-hero hero-tint-${tint}` : 'page-hero'}>
        <p className="eyebrow">{eyebrow}</p>
        <h1>{title}</h1>
        <p>{lede}</p>
        {actions && <div className="dv-hero-actions">{actions}</div>}
      </header>
      {page && <HeroArt page={page} />}
    </div>
  );
}
