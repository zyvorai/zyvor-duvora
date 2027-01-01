// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api } from '../api';
import { Empty, Section, Table } from '../components/kit';
import { labelText, parseLabels } from '../lib/labels';
import { useFleet, useResource } from '../store';
import type { DeviceGroup } from '../types';

export default function Groups() {
  const { isAdmin, toast, openPlanFor } = useFleet();
  const { data, reload } = useResource<DeviceGroup[]>('groups', 10000);
  const [form, setForm] = useState({ id: '', devices: '', labels: '' });

  async function run(action: () => Promise<unknown>, done: string) {
    try {
      await action();
      toast(done);
      await reload();
    } catch (e) {
      toast((e as Error).message);
    }
  }

  function save(e: React.FormEvent) {
    e.preventDefault();
    const labels = parseLabels(form.labels);
    if (!labels) {
      toast('Labels are written name=value, separated by commas.');
      return;
    }
    const devices = form.devices.split(',').map((x) => x.trim()).filter(Boolean);
    void run(() => api(`groups/${encodeURIComponent(form.id)}`, 'PUT', { devices, labels }), 'Group saved.');
  }

  return (
    <div className="grid">
      <Section
        eyebrow="GROUPS"
        title="Saved device groups"
        lede="A preview expands the group to explicit device ids, and the plan keeps exactly those. Later label changes never widen an existing plan."
      >
        {data?.length ? (
          <Table heads={['Group', 'Selects', 'Members now', '']} label="Device groups">
            {data.map((g) => (
              <tr key={g.id}>
                <td>
                  <strong>{g.id}</strong>
                </td>
                <td className="dv-mono dv-wrap">{[labelText(g.labels), g.devices.join(', ')].filter(Boolean).join(' + ')}</td>
                <td className="dv-mono dv-wrap">{g.members.join(', ') || 'None'}</td>
                <td>
                  {isAdmin && (
                    <div className="dv-actions">
                      <button type="button" className="btn-secondary" disabled={!g.members.length} onClick={() => openPlanFor('upgrade', g.members, { group: g.id })}>
                        Plan upgrade
                      </button>
                      <button type="button" className="btn-secondary" disabled={!g.members.length} onClick={() => openPlanFor('release', g.members, { group: g.id })}>
                        Plan release
                      </button>
                      <button type="button" className="btn-secondary" onClick={() => run(() => api(`groups/${g.id}`, 'DELETE'), 'Group deleted.')}>
                        Delete
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          <Empty title="No groups yet.">Label devices under Fleet → Devices, then select them by label.</Empty>
        )}
        {isAdmin && (
          <form className="toolbar" onSubmit={save}>
            <label className="tokenbox">
              Group id
              <input aria-label="Group id" value={form.id} onChange={(e) => setForm({ ...form, id: e.target.value })} required />
            </label>
            <label className="tokenbox">
              Label selector
              <input aria-label="Group labels" value={form.labels} onChange={(e) => setForm({ ...form, labels: e.target.value })} placeholder="tier=edge" />
            </label>
            <label className="tokenbox">
              Devices
              <input aria-label="Group devices" value={form.devices} onChange={(e) => setForm({ ...form, devices: e.target.value })} placeholder="bf3-01, bf3-02" />
            </label>
            <button type="submit" className="primary" disabled={!form.devices && !form.labels}>
              Save group
            </button>
          </form>
        )}
      </Section>
    </div>
  );
}
