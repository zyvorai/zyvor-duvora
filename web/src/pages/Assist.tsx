// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api } from '../api';
import DraftCard from '../components/DraftCard';
import { Empty, Section, Table } from '../components/kit';
import { useFleet, useResource } from '../store';
import type { AiStatus, Draft, NoiseReport } from '../types';

const EXAMPLES = [
  'Silence temperature-high on bf3-03 for 4 hours because of a fan swap',
  'Set the temperature-high threshold to 75',
  'Maintenance window for bf3-01 and bf3-02 on saturday 22:00-02:00',
];

export default function Assist() {
  const { isAdmin } = useFleet();
  const { data: ai } = useResource<AiStatus>('ai');
  const noise = useResource<NoiseReport>('ai/noise', 30000);
  const [intent, setIntent] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  const [review, setReview] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function ask(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    setDraft(null);
    try {
      setDraft(await api<Draft>('ai/draft', 'POST', { intent }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid">
      <Section
        eyebrow="DRAFT"
        title="Describe the change"
        lede={
          ai?.llm
            ? `${ai.model} fills in a draft, which is checked like any other change and shown before it can be applied.`
            : 'No language model is configured, so only simple requests are understood. The examples show the forms.'
        }
      >
        {!isAdmin ? (
          <p className="dv-notice">Only administrators can draft and apply changes.</p>
        ) : (
          <>
            <form className="toolbar" onSubmit={ask}>
              <label className="tokenbox dv-intent">
                Request
                <input aria-label="Change request" value={intent} maxLength={1000} onChange={(e) => setIntent(e.target.value)} placeholder={EXAMPLES[0]} required minLength={3} />
              </label>
              <button type="submit" className="primary" disabled={busy}>
                {busy ? 'Drafting…' : 'Draft'}
              </button>
            </form>
            <div className="chips" role="group" aria-label="Example requests">
              {EXAMPLES.map((x) => (
                <button type="button" key={x} onClick={() => setIntent(x)}>
                  {x}
                </button>
              ))}
            </div>
          </>
        )}
        {error && (
          <p className="login-error" role="alert">
            {error}
          </p>
        )}
        {draft && <DraftCard key={draft.digest} draft={draft} />}
      </Section>
      <Section eyebrow="NOISE ADVISOR" title="Alerts that keep coming back" lede={noise.data?.note}>
        {noise.error && <p className="login-error">{noise.error}</p>}
        {noise.data?.items.length ? (
          <Table heads={['Rule and target', 'What happened', 'Suggestion', '']} label="Noisy alerts">
            {noise.data.items.map((i) => {
              const key = `${i.rule}:${i.target}`;
              return (
                <tr key={key}>
                  <td className="dv-mono">
                    {i.rule}
                    <small className="dv-sub">{i.target}</small>
                  </td>
                  <td className="dv-wrap">{i.summary}</td>
                  <td className="dv-wrap">
                    {i.advice}
                    {review === key && i.draft && <DraftCard draft={i.draft} onApplied={() => void noise.reload()} />}
                  </td>
                  <td>
                    {i.draft && isAdmin && (
                      <button type="button" className="btn-secondary" onClick={() => setReview(review === key ? '' : key)} aria-pressed={review === key}>
                        Review draft
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </Table>
        ) : (
          noise.data && <Empty title="Nothing looks noisy.">Rules that repeatedly open and clear on their own are listed here.</Empty>
        )}
      </Section>
    </div>
  );
}
