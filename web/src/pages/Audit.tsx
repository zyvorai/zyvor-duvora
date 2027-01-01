// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api, download, saveJSON } from '../api';
import { Badge, Empty, Section, Table } from '../components/kit';
import { auditQuery, verdictText } from '../lib/audit';
import { detailText, when } from '../lib/format';
import { useFleet, useResource } from '../store';
import type { AuditPage, AuditVerification } from '../types';

const EMPTY = { q: '', actor: '', action: '', since: '', until: '' };

export default function Audit() {
  const { snapshot, isAdmin, toast } = useFleet();
  const [filters, setFilters] = useState(EMPTY);
  const [before, setBefore] = useState<number | null>(null);
  const [checked, setChecked] = useState<AuditVerification | null>(null);
  const query = auditQuery(filters, before);
  const { data, error } = useResource<AuditPage>(`audit${query}`, before ? 0 : 5000, [query]);
  if (!snapshot) return null;

  const field = (key: keyof typeof EMPTY, label: string, placeholder = '', type = 'text') => (
    <label className="tokenbox">
      {label}
      <input
        aria-label={label}
        type={type}
        value={filters[key]}
        placeholder={placeholder}
        onChange={(e) => {
          setFilters({ ...filters, [key]: e.target.value });
          setBefore(null);
        }}
      />
    </label>
  );

  async function verify() {
    try {
      setChecked(await api<AuditVerification>('audit/verify'));
    } catch (e) {
      toast((e as Error).message);
    }
  }

  const save = (path: string, name: string) => download(path, name).catch((e) => toast(e.message));

  return (
    <div className="grid">
      <Section
        eyebrow="EVIDENCE"
        title="Audit events"
        lede="Search the whole retained history. Each row is chained to the one before it, so a later edit or deletion shows up when verified."
        actions={
          <>
            <button type="button" className="btn-secondary" onClick={verify}>
              Verify chain
            </button>
            <button type="button" className="btn-secondary" onClick={() => save(`audit.csv${auditQuery(filters, null)}`, 'duvora-audit.csv')}>
              Export CSV
            </button>
            <button type="button" className="btn-secondary" onClick={() => saveJSON(snapshot, 'duvora-evidence.json')}>
              Export evidence
            </button>
            {isAdmin && (
              <button type="button" className="btn-secondary" onClick={() => save('backup', 'duvora-backup.db')}>
                Download backup
              </button>
            )}
          </>
        }
      >
        {checked && (
          <div className={`dv-notice ${checked.ok ? '' : 'warning'}`} role="status">
            <Badge tone={checked.ok ? 'ok' : 'bad'}>{checked.ok ? 'intact' : 'broken'}</Badge> {verdictText(checked)}
            {checked.head && <small className="dv-sub dv-mono dv-wrap">Head {checked.head}</small>}
          </div>
        )}
        <div className="toolbar">
          {field('q', 'Filter audit', 'Any text')}
          {field('actor', 'Principal')}
          {field('action', 'Action or prefix', 'plan.')}
          {field('since', 'Since (UTC)', '', 'date')}
          {field('until', 'Until (UTC)', '', 'date')}
        </div>
        {error && <p className="login-error">{error}</p>}
        {data?.events.length ? (
          <>
            <Table heads={['Sequence', 'Action', 'Principal', 'Time', 'Detail']} label="Audit events">
              {data.events.map((x) => (
                <tr key={x.seq}>
                  <td>{x.seq}</td>
                  <td>
                    <strong>{x.action}</strong>
                  </td>
                  <td>{x.actor}</td>
                  <td>{when(x.time)}</td>
                  <td className="dv-mono dv-wrap">{detailText(x.detail)}</td>
                </tr>
              ))}
            </Table>
            <div className="dv-dialog-actions">
              {before && (
                <button type="button" className="btn-secondary" onClick={() => setBefore(null)}>
                  Newest
                </button>
              )}
              {data.next_before && (
                <button type="button" className="btn-secondary" onClick={() => setBefore(data.next_before)}>
                  Older
                </button>
              )}
            </div>
          </>
        ) : (
          <Empty title="No matching events." />
        )}
      </Section>
    </div>
  );
}
