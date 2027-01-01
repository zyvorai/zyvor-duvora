// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api } from '../api';
import { when } from '../lib/format';
import { useFleet, useResource } from '../store';
import type { IncidentDetail, User } from '../types';
import { Section, Table } from './kit';

export default function IncidentPanel({ id, onClose, onChange }: { id: string; onClose: () => void; onChange: () => void }) {
  const { isAdmin, toast } = useFleet();
  const { data, error, reload } = useResource<IncidentDetail>(`incidents/${id}`, 5000, [id]);
  const { data: users } = useResource<User[]>(isAdmin ? 'users' : null);
  const [note, setNote] = useState('');

  async function send(path: string, body: unknown, done: string) {
    try {
      await api(`incidents/${id}/${path}`, 'POST', body);
      toast(done);
      await reload();
      onChange();
      return true;
    } catch (e) {
      toast((e as Error).message);
      return false;
    }
  }

  const inc = data?.incident;
  return (
    <Section
      eyebrow="TIMELINE"
      title={inc ? inc.title : 'Loading…'}
      lede={inc ? `${inc.state} · assigned to ${inc.assignee || 'nobody'}` : undefined}
      actions={
        <button type="button" className="btn-secondary" onClick={onClose}>
          Close
        </button>
      }
    >
      {error && <p className="login-error">{error}</p>}
      {data && (
        <>
          <Table heads={['Time', 'What', 'Who', 'Detail']} label="Incident timeline">
            {data.timeline.map((e, i) => (
              <tr key={i}>
                <td>{when(e.time)}</td>
                <td>{e.kind}</td>
                <td>{e.actor}</td>
                <td className="dv-wrap">{e.text}</td>
              </tr>
            ))}
          </Table>
          {isAdmin && (
            <form
              className="toolbar"
              onSubmit={(e) => {
                e.preventDefault();
                void send('notes', { text: note }, 'Note added.').then((ok) => ok && setNote(''));
              }}
            >
              <label>
                Assignee
                <select aria-label="Assignee" value={inc?.assignee || ''} onChange={(e) => send('assign', { assignee: e.target.value || null }, 'Assignee updated.')}>
                  <option value="">Nobody</option>
                  {(users || [])
                    .filter((u) => !u.disabled)
                    .map((u) => (
                      <option key={u.username} value={u.username}>
                        {u.username}
                      </option>
                    ))}
                </select>
              </label>
              <label className="tokenbox">
                Note
                <input aria-label="Incident note" value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
              </label>
              <button type="submit" className="primary" disabled={!note.trim()}>
                Add note
              </button>
            </form>
          )}
        </>
      )}
    </Section>
  );
}
