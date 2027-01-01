// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { useResource } from '../store';
import type { AiStatus, PlanReview } from '../types';
import { Badge } from './kit';

const TONE = { high: 'bad', medium: 'warn', low: 'info', info: 'idle', none: 'idle' } as const;

/** Local risk findings for a plan, with a model summary on request. It informs; it gates nothing. */
export default function RiskReview({ plan }: { plan: string }) {
  const [summarize, setSummarize] = useState(false);
  const { data: ai } = useResource<AiStatus>('ai');
  const { data, error } = useResource<PlanReview>(`plans/${plan}/review${summarize ? '?llm=1' : ''}`, 0, [plan, summarize]);

  return (
    <div className="dv-review" role="region" aria-label="Plan risk review">
      <p>
        <strong>Risk review</strong> {data && <Badge tone={TONE[data.level]}>{data.level === 'none' ? 'nothing found' : `${data.level} risk`}</Badge>}
      </p>
      {error && <p className="login-error">Review unavailable: {error}</p>}
      {data && (
        <>
          <p className="dv-fine">
            {data.narrative_source === 'llm' ? 'Suggested summary by the language model; verify it against the findings: ' : ''}
            {data.narrative}
          </p>
          {data.narrative_error && <p className="dv-fine">Language model unavailable ({data.narrative_error}).</p>}
          <ul>
            {data.findings.map((f, i) => (
              <li key={`${f.id}-${i}`}>
                <Badge tone={TONE[f.severity]}>{f.severity}</Badge> {f.text}
              </li>
            ))}
          </ul>
          {ai?.llm && !summarize && (
            <button type="button" className="btn-secondary" onClick={() => setSummarize(true)}>
              Add AI summary
            </button>
          )}
        </>
      )}
    </div>
  );
}
