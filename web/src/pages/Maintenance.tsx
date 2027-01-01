// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api } from '../api';
import { Badge, Empty, Section, Table } from '../components/kit';
import { when } from '../lib/format';
import { DAYS, scheduleText } from '../lib/windows';
import { useFleet, useResource } from '../store';
import type { AlertRule, MaintenanceWindow, Silence } from '../types';

const EMPTY = { id: '', devices: '', kind: 'weekly', start: '22:00', end: '02:00', from: '', to: '' };

export default function Maintenance() {
  const { isAdmin, toast, snapshot } = useFleet();
  const windows = useResource<MaintenanceWindow[]>('windows', 10000);
  const silences = useResource<Silence[]>('silences', 10000);
  const rules = useResource<AlertRule[]>('alert-rules');
  const [form, setForm] = useState(EMPTY);
  const [days, setDays] = useState<string[]>(['sat', 'sun']);
  const [silence, setSilence] = useState({ rule: '', device: '', hours: '4', reason: '' });

  async function run(action: () => Promise<unknown>, done: string, reload: () => Promise<void>) {
    try {
      await action();
      toast(done);
      await reload();
    } catch (e) {
      toast((e as Error).message);
    }
  }

  function saveWindow(e: React.FormEvent) {
    e.preventDefault();
    const devices = form.devices.split(',').map((x) => x.trim()).filter(Boolean);
    const schedule =
      form.kind === 'weekly'
        ? { weekly: { days, start: form.start, end: form.end } }
        : { start: form.from && new Date(form.from).toISOString(), end: form.to && new Date(form.to).toISOString() };
    void run(() => api(`windows/${encodeURIComponent(form.id)}`, 'PUT', { devices, ...schedule }), 'Window saved.', windows.reload);
  }

  function addSilence(e: React.FormEvent) {
    e.preventDefault();
    const body = { rule: silence.rule || '*', device: silence.device || '*', hours: Number(silence.hours), reason: silence.reason };
    void run(() => api('silences', 'POST', body), 'Silence added.', silences.reload);
  }

  return (
    <div className="grid">
      <Section
        eyebrow="CHANGE CONTROL"
        title="Maintenance windows"
        lede="A device named by an enabled window only accepts plan apply while one of its windows is open. An administrator may override with a reason, which is audited. Steering bypass, the kill switch and rollback are never held back. A window that has ended keeps restricting until you delete it."
      >
        {windows.error && <p className="login-error">{windows.error}</p>}
        {windows.data?.length ? (
          <Table heads={['Window', 'Devices', 'Schedule', 'Now', '']} label="Maintenance windows">
            {windows.data.map((w) => (
              <tr key={w.id}>
                <td>
                  <strong>{w.id}</strong>
                </td>
                <td className="dv-mono dv-wrap">{w.devices.join(', ')}</td>
                <td>{scheduleText(w)}</td>
                <td>
                  <Badge tone={!w.enabled ? 'idle' : w.open ? 'ok' : 'warn'}>{!w.enabled ? 'disabled' : w.open ? 'open' : 'closed'}</Badge>
                </td>
                <td>
                  {isAdmin && (
                    <button type="button" className="btn-secondary" onClick={() => run(() => api(`windows/${w.id}`, 'DELETE'), 'Window deleted.', windows.reload)}>
                      Delete
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          <Empty title="No maintenance windows.">Without one, plans can be applied at any time.</Empty>
        )}
        {isAdmin && (
          <form className="toolbar" onSubmit={saveWindow}>
            <label className="tokenbox">
              Window id
              <input aria-label="Window id" value={form.id} onChange={(e) => setForm({ ...form, id: e.target.value })} placeholder="weekend" required />
            </label>
            <label className="tokenbox">
              Devices
              <input aria-label="Window devices" value={form.devices} onChange={(e) => setForm({ ...form, devices: e.target.value })} placeholder={(snapshot?.devices || []).slice(0, 2).map((d) => d.id).join(', ')} required />
            </label>
            <label>
              Repeats
              <select aria-label="Window kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
                <option value="weekly">Weekly (UTC)</option>
                <option value="once">Once</option>
              </select>
            </label>
            {form.kind === 'weekly' ? (
              <>
                <div className="chips" role="group" aria-label="Window days">
                  {DAYS.map((d) => (
                    <button key={d} type="button" aria-pressed={days.includes(d)} onClick={() => setDays(days.includes(d) ? days.filter((x) => x !== d) : [...days, d])}>
                      {d}
                    </button>
                  ))}
                </div>
                <label className="tokenbox">
                  From (UTC)
                  <input type="time" value={form.start} onChange={(e) => setForm({ ...form, start: e.target.value })} required />
                </label>
                <label className="tokenbox">
                  To (UTC)
                  <input type="time" value={form.end} onChange={(e) => setForm({ ...form, end: e.target.value })} required />
                </label>
              </>
            ) : (
              <>
                <label className="tokenbox">
                  Start (local time)
                  <input type="datetime-local" value={form.from} onChange={(e) => setForm({ ...form, from: e.target.value })} required />
                </label>
                <label className="tokenbox">
                  End (local time)
                  <input type="datetime-local" value={form.to} onChange={(e) => setForm({ ...form, to: e.target.value })} required />
                </label>
              </>
            )}
            <button type="submit" className="primary">
              Save window
            </button>
          </form>
        )}
      </Section>
      <Section
        eyebrow="ALERTS"
        title="Silences"
        lede="A silenced incident is still recorded and listed. It is left out of the navigation count and starts no playbook or notification until the silence expires."
      >
        {silences.data?.length ? (
          <Table heads={['Rule', 'Device', 'Reason', 'Expires', '']} label="Silences">
            {silences.data.map((s) => (
              <tr key={s.id}>
                <td className="dv-mono">{s.rule}</td>
                <td className="dv-mono">{s.device}</td>
                <td>
                  {s.reason}
                  <small className="dv-sub">by {s.created_by}</small>
                </td>
                <td>{when(s.expires)}</td>
                <td>
                  {isAdmin && (
                    <button type="button" className="btn-secondary" onClick={() => run(() => api(`silences/${s.id}`, 'DELETE'), 'Silence removed.', silences.reload)}>
                      Remove
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        ) : (
          <Empty title="No active silences." />
        )}
        {isAdmin && (
          <form className="toolbar" onSubmit={addSilence}>
            <label>
              Rule
              <select aria-label="Silence rule" value={silence.rule} onChange={(e) => setSilence({ ...silence, rule: e.target.value })}>
                <option value="">Any rule</option>
                {(rules.data || []).map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.id}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Device
              <select aria-label="Silence device" value={silence.device} onChange={(e) => setSilence({ ...silence, device: e.target.value })}>
                <option value="">Any device</option>
                {(snapshot?.devices || []).map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.id}
                  </option>
                ))}
              </select>
            </label>
            <label className="tokenbox">
              Hours
              <input aria-label="Silence hours" type="number" min="0.25" max="720" step="any" value={silence.hours} onChange={(e) => setSilence({ ...silence, hours: e.target.value })} required />
            </label>
            <label className="tokenbox">
              Reason
              <input aria-label="Silence reason" value={silence.reason} minLength={3} onChange={(e) => setSilence({ ...silence, reason: e.target.value })} required />
            </label>
            <button type="submit" className="primary" disabled={!silence.rule && !silence.device}>
              Add silence
            </button>
          </form>
        )}
      </Section>
    </div>
  );
}
