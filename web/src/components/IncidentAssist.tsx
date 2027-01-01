// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api } from '../api';
import { ago, when } from '../lib/format';
import { useResource } from '../store';
import type { AiStatus, Postmortem, SimilarIncidents } from '../types';
import { Section, Table } from './kit';

/** Similar earlier incidents and a drafted post-incident report for one incident. */
export default function IncidentAssist({ id, onClose }: { id: string; onClose: () => void }) {
  const { data, error } = useResource<SimilarIncidents>(`incidents/${id}/similar`, 0, [id]);
  const { data: ai } = useResource<AiStatus>('ai');
  const [report, setReport] = useState<Postmortem | null>(null);
  const [failed, setFailed] = useState('');
  const [busy, setBusy] = useState(false);

  async function draft(llm: boolean) {
    setBusy(true);
    setFailed('');
    try {
      setReport(await api<Postmortem>(`incidents/${id}/postmortem${llm ? '?llm=1' : ''}`));
    } catch (e) {
      setFailed((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function save() {
    if (!report) return;
    const url = URL.createObjectURL(new Blob([report.markdown], { type: 'text/markdown' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `incident-${id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <Section
      eyebrow="HISTORY"
      title="Similar earlier incidents"
      lede="Matched on rule, target, host and wording, on this server. A match is a lead to check, not a diagnosis."
      actions={
        <button type="button" className="btn-secondary" onClick={onClose}>
          Close
        </button>
      }
    >
      {error && <p className="login-error">{error}</p>}
      {data && !data.similar.length && <p className="dv-fine">No similar earlier incident is retained.</p>}
      {data && data.similar.length > 0 && (
        <Table heads={['Incident', 'Why', 'How it ended', 'Notes']} label="Similar incidents">
          {data.similar.map((s) => (
            <tr key={s.id}>
              <td>
                <strong>{s.title}</strong>
                <small className="dv-sub">{when(s.opened)} · {ago(s.opened)}</small>
              </td>
              <td>{s.why.join(', ')}</td>
              <td>
                {s.duration_seconds === null ? s.state : `${Math.max(1, Math.round(s.duration_seconds / 60))} min`}
                {s.resolved_by && <small className="dv-sub">{s.resolved_by === 'alerts' ? 'cleared by itself' : `resolved by ${s.resolved_by}`}</small>}
              </td>
              <td className="dv-wrap">{s.notes.join(' · ') || 'none'}</td>
            </tr>
          ))}
        </Table>
      )}
      <div className="toolbar">
        <button type="button" className="primary" onClick={() => draft(false)} disabled={busy}>
          Draft report
        </button>
        {ai?.llm && (
          <button type="button" className="btn-secondary" onClick={() => draft(true)} disabled={busy}>
            Draft with AI summary
          </button>
        )}
        {report && (
          <button type="button" className="btn-secondary" onClick={save}>
            Download
          </button>
        )}
      </div>
      {failed && <p className="login-error">{failed}</p>}
      {report && (
        <>
          {report.error && <p className="dv-fine">Language model unavailable ({report.error}); the report has no written summary.</p>}
          <pre className="dv-report" aria-label="Post-incident report draft">
            {report.markdown}
          </pre>
        </>
      )}
    </Section>
  );
}
