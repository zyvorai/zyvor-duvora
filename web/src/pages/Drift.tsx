// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { Badge, Empty, Metrics, Section, Table } from '../components/kit';
import { driftTone, stateText } from '../lib/drift';
import { sourceLabel } from '../lib/format';
import { useResource } from '../store';
import type { DriftPart, DriftReport } from '../types';

function Cell({ part }: { part: DriftPart }) {
  return (
    <td>
      <Badge tone={driftTone(part.status)}>{part.status}</Badge>
      {part.desired != null && <small className="dv-sub dv-wrap">desired: {stateText(part.desired)}</small>}
      {part.observed != null && <small className="dv-sub dv-wrap">observed: {stateText(part.observed)}</small>}
      {part.detail && <small className="dv-sub">{part.detail}</small>}
    </td>
  );
}

export default function Drift() {
  const { data, error } = useResource<DriftReport>('drift', 10000);
  return (
    <div className="grid">
      <Section
        eyebrow="DRIFT"
        title="Desired against observed"
        lede="In sync means a fresh observation agrees. Simulated devices have nothing to observe, and a stale or missing observation is unknown, never in sync. This page changes nothing."
      >
        {error && <p className="login-error">{error}</p>}
        {data && (
          <Metrics
            items={[
              { label: 'drift', value: data.summary.drift },
              { label: 'unknown', value: data.summary.unknown },
              { label: 'in sync', value: data.summary['in-sync'] },
              { label: 'simulated', value: data.summary.simulated },
              { label: 'nothing requested', value: data.summary.none },
            ]}
          />
        )}
        {data?.devices.length ? (
          <Table heads={['Device', 'Isolation', 'Steering', 'Services']} label="Drift report">
            {data.devices.map((d) => (
              <tr key={d.id}>
                <td>
                  <strong>{d.id}</strong>
                  <small className="dv-sub">{sourceLabel(d.source)}</small>
                </td>
                <Cell part={d.isolation} />
                <Cell part={d.steering} />
                <Cell part={d.services} />
              </tr>
            ))}
          </Table>
        ) : (
          <Empty title="No devices." />
        )}
      </Section>
    </div>
  );
}
