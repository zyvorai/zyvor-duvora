// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api } from '../api';
import { changedFields } from '../lib/drafts';
import { useFleet } from '../store';
import type { Draft } from '../types';
import { Badge, Table } from './kit';

/** A suggested change: what it would alter, its warnings, and the administrator's separate apply. */
export default function DraftCard({ draft, onApplied }: { draft: Draft; onApplied?: () => void }) {
  const { isAdmin, toast } = useFleet();
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const changes = changedFields(draft.before, draft.after);

  async function apply() {
    setBusy(true);
    setError('');
    try {
      await api('ai/draft/apply', 'POST', { kind: draft.kind, id: draft.id, body: draft.body, digest: draft.digest });
      setDone(true);
      toast('Draft applied.');
      onApplied?.();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="dv-plan" role="group" aria-label="Suggested change">
      <Badge tone="info">suggestion</Badge>{' '}
      <strong>
        {draft.kind.replace('_', ' ')} {draft.id || ''}
      </strong>
      <p className="dv-fine">
        {draft.source === 'model' ? 'Drafted by the language model. ' : 'Read by the built-in rules. '}
        Nothing changes until an administrator applies it.
      </p>
      {draft.warnings.map((w) => (
        <p key={w} className="dv-notice warning">
          {w}
        </p>
      ))}
      <Table heads={['Field', 'Now', 'Draft']} label="Draft difference">
        {changes.map((c) => (
          <tr key={c.field}>
            <td>{c.field}</td>
            <td className="dv-mono dv-wrap">{c.before}</td>
            <td className="dv-mono dv-wrap">{c.after}</td>
          </tr>
        ))}
      </Table>
      {error && (
        <p className="login-error" role="alert">
          {error}
        </p>
      )}
      {done ? (
        <p className="dv-fine">Applied and recorded in the audit trail.</p>
      ) : (
        isAdmin && (
          <button type="button" className="primary" onClick={apply} disabled={busy || !changes.length}>
            Apply draft
          </button>
        )
      )}
    </div>
  );
}
