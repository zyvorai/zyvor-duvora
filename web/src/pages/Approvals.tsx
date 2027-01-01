// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api } from '../api';
import RiskReview from '../components/RiskReview';
import { Badge, Empty, Notice, Section, Table } from '../components/kit';
import { when } from '../lib/format';
import { closedDevices } from '../lib/windows';
import { useFleet, useResource } from '../store';
import type { Job, PendingPlan } from '../types';

export default function Approvals() {
  const { isAdmin, session, snapshot, toast, refresh } = useFleet();
  const { data, error, reload } = useResource<PendingPlan[]>(isAdmin ? 'plans' : null, 5000);
  const twoPerson = Boolean(snapshot?.two_person);
  const [reviewing, setReviewing] = useState('');

  async function approve(p: PendingPlan) {
    try {
      await api(`plans/${p.id}/approve`, 'POST', {});
      toast('Plan approved. Its creator can apply it now.');
      await reload();
    } catch (e) {
      toast((e as Error).message);
    }
  }

  async function apply(p: PendingPlan) {
    const typed = window.prompt(`Type ${p.confirmation} to apply`);
    if (typed === null) return;
    const closed = closedDevices(p);
    const reason = closed.length ? window.prompt(`${closed.join(', ')} is outside its maintenance window. Override reason:`) : '';
    if (closed.length && !reason) return;
    try {
      const job = await api<Job>(`plans/${p.id}/apply`, 'POST', { confirmation: typed, ...(reason ? { override_reason: reason } : {}) });
      toast(`Job queued: ${job.action}`);
      await Promise.all([reload(), refresh()]);
    } catch (e) {
      toast((e as Error).message);
    }
  }

  return (
    <div className="grid">
      <Section
        eyebrow="CHANGE CONTROL"
        title="Plans waiting"
        lede={
          twoPerson
            ? 'Two-person approval is on: a different named administrator approves, then the creator applies.'
            : 'Two-person approval is off. Set DUVORA_TWO_PERSON=1 on the server to require a second administrator.'
        }
      >
        {!isAdmin && <Notice>Only administrators can see and approve plans.</Notice>}
        {error && <p className="login-error">{error}</p>}
        {data?.length ? (
          <Table heads={['Change', 'Devices', 'Created by', 'Approval', 'Expires', '']} label="Pending plans">
            {data.map((p) => (
              <tr key={p.id}>
                <td>
                  <strong>{p.spec.action}</strong>
                  <small className="dv-sub">{p.mode}</small>
                </td>
                <td className="dv-mono dv-wrap">{p.spec.devices.join(', ')}</td>
                <td>{p.creator}</td>
                <td>
                  {p.blockers.length ? (
                    <Badge tone="bad">blocked</Badge>
                  ) : !p.approval_required ? (
                    <Badge>not required</Badge>
                  ) : p.approval ? (
                    <Badge tone="ok">by {p.approval.approver}</Badge>
                  ) : (
                    <Badge tone="warn">waiting</Badge>
                  )}
                  {closedDevices(p).length > 0 && <small className="dv-sub">outside window</small>}
                </td>
                <td>{when(p.expires)}</td>
                <td>
                  <div className="dv-actions">
                    <button type="button" className="btn-secondary" onClick={() => setReviewing(reviewing === p.id ? '' : p.id)} aria-pressed={reviewing === p.id}>
                      Review
                    </button>
                    {p.approval_required && !p.approval && p.creator !== session.actor && !p.blockers.length && (
                      <button type="button" className="btn-success" onClick={() => approve(p)}>
                        Approve
                      </button>
                    )}
                    {!p.blockers.length && (p.creator === session.actor || p.creator.startsWith('playbook:')) && (!p.approval_required || p.approval) && (
                      <button type="button" className="primary" onClick={() => apply(p)}>
                        Apply
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          <Empty title="No plans are waiting.">Previewed plans appear here until they are applied or expire.</Empty>
        )}
        {data?.some((p) => p.id === reviewing) && <RiskReview key={reviewing} plan={reviewing} />}
      </Section>
    </div>
  );
}
