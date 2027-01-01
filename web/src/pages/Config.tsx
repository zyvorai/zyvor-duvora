// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { api, saveJSON } from '../api';
import { Notice, Section, Table } from '../components/kit';
import { sectionText } from '../lib/drift';
import { useFleet } from '../store';
import type { ConfigDiff } from '../types';

export default function Config() {
  const { isAdmin, toast } = useFleet();
  const [text, setText] = useState('');
  const [diff, setDiff] = useState<ConfigDiff | null>(null);
  const [error, setError] = useState('');

  const edit = (value: string) => {
    setText(value);
    setDiff(null);
    setError('');
  };

  async function exportConfig() {
    try {
      saveJSON(await api('config/export'), 'duvora-config.json');
    } catch (e) {
      toast((e as Error).message);
    }
  }

  async function run(importing: boolean) {
    setError('');
    let config: unknown;
    try {
      config = JSON.parse(text);
    } catch {
      setError('That is not valid JSON.');
      return;
    }
    try {
      if (importing && diff) {
        const done = await api<{ imported: number }>('config/import', 'POST', { config, digest: diff.digest });
        toast(`Imported ${done.imported} change${done.imported === 1 ? '' : 's'}. No device was changed.`);
        setDiff(null);
      } else {
        setDiff(await api<ConfigDiff>('config/diff', 'POST', { config }));
      }
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (!isAdmin) return <Notice>Only administrators can export or import configuration.</Notice>;

  return (
    <div className="grid">
      <Section
        eyebrow="CONFIGURATION"
        title="Keep configuration in Git"
        lede="Alert rules, steering rule sets, playbooks, groups and maintenance windows as one JSON file. Import creates and updates after you review the difference. It never deletes, and it applies nothing to a device."
        actions={
          <button type="button" className="btn-secondary" onClick={exportConfig}>
            Export JSON
          </button>
        }
      >
        <div className="dv-fields">
          <label className="tokenbox" htmlFor="f-config-file">
            Configuration file
            <input id="f-config-file" type="file" accept="application/json,.json" onChange={(e) => e.target.files?.[0]?.text().then(edit)} />
          </label>
          <label className="tokenbox" htmlFor="f-config-text">
            Or paste it here
            <textarea id="f-config-text" className="dv-mono" rows={10} value={text} onChange={(e) => edit(e.target.value)} />
          </label>
        </div>
        {error && (
          <p className="login-error" role="alert">
            {error}
          </p>
        )}
        {diff && (
          <Table heads={['Section', 'Difference', 'Changed ids']} label="Configuration diff">
            {Object.entries(diff.changes).map(([section, c]) => (
              <tr key={section}>
                <td>
                  <strong>{section.replace('_', ' ')}</strong>
                </td>
                <td>{sectionText(c)}</td>
                <td className="dv-mono dv-wrap">
                  {[...c.create.map((x) => `+ ${x.id}`), ...c.update.map((x) => `~ ${x.id}`)].join(', ') || 'None'}
                  {c.update.map((x) => (
                    <details key={x.id}>
                      <summary>{x.id}: before and after</summary>
                      <pre>{JSON.stringify({ before: x.before, after: x.after }, null, 2)}</pre>
                    </details>
                  ))}
                </td>
              </tr>
            ))}
          </Table>
        )}
        <div className="dv-dialog-actions">
          <button type="button" className="btn-secondary" disabled={!text.trim()} onClick={() => run(false)}>
            Preview difference
          </button>
          <button type="button" className="primary" disabled={!diff || !diff.writes} onClick={() => run(true)}>
            Import {diff ? diff.writes : 0} change{diff?.writes === 1 ? '' : 's'}
          </button>
        </div>
      </Section>
    </div>
  );
}
