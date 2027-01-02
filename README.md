<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="Duvora: plans, isolation and evidence for DPUs. Try it on four simulated BlueField devices.">

[![CI](https://github.com/zyvorai/zyvor-duvora/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-duvora/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-duvora?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-duvora/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](docs/OVERVIEW.md) &nbsp;·&nbsp; [API](docs/API.md) &nbsp;·&nbsp; [Operations](docs/OPERATIONS.md) &nbsp;·&nbsp; [Website](https://zyvor.dev/duvora)

</div>

**Design the DPU change, review it, apply it and roll it back, before the hardware arrives.**

![The console overview: fleet pulse, DPU fleet and active incidents](docs/ux/console-overview.jpg)

<table>
<tr>
<td width="50%"><img src="docs/ux/console-steering.jpg" alt="Steering: rule sets, shadow verdicts and a rule test"></td>
<td width="50%"><img src="docs/ux/console-ai-traffic.jpg" alt="AI traffic inspection in the console"></td>
</tr>
</table>

## Quickstart

Needs Python 3.11 or later and Node.js with npm (to build the console).

```bash
git clone https://github.com/zyvorai/zyvor-duvora.git && cd zyvor-duvora
make web && python3 -m duvora.server --demo
```

Open <http://127.0.0.1:8787> and sign in as **admin**. There is no default password: the first start generates one, writes it to `dpu.db.initial-password` (owner-only, beside the database) and prints that path. Change it under Govern, Users. Four simulated BlueField devices appear. Deploy to k3s with `./scripts/deploy-remote.sh user@host` (it generates the admin password), or see [Operations](docs/OPERATIONS.md).

## What you get

<table>
<tr>
<td width="50%" valign="top">

**Fleet workflows**

Service, isolation, upgrade and rollback on four simulated BlueField devices; read-only PCI and DPF inventory. [Hardware](docs/HARDWARE.md)

</td>
<td width="50%" valign="top">

**Plans and evidence**

Plans bound to their creator, expiring in five minutes, with idempotent apply and a JSON evidence trail.

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Safe rollback**

Snapshots with a revision guard: rollback refuses to overwrite newer state.

</td>
<td width="50%" valign="top">

**Node isolation**

Shadow first, leased enforce, a kill switch, an agent fail-safe and a local override file.

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Traffic steering**

Ordered 5-tuple rules: bypass, allow, inspect or drop, in the host kernel or in simulation. [Steering](docs/STEERING.md)

</td>
<td width="50%" valign="top">

**eBPF telemetry**

Duvora's own TCX and tracepoint programs, loaded through libbpf. [eBPF](docs/EBPF.md)

</td>
</tr>
<tr>
<td width="50%" valign="top">

**AI traffic inspection**

Flags prompt injection, secrets and personal data in sampled LLM traffic; shadow-AI discovery and artifact scans. [AI](docs/AI.md)

</td>
<td width="50%" valign="top">

**Assistance, never autopilot**

Describe a change and review the draft; plan risk review, incident history and noise advice. A person applies. [AI](docs/AI.md)

</td>
</tr>
</table>

## How it works

```mermaid
flowchart LR
  U([Console · CLI · bridges · agents]) --> API[One authenticated API]
  API --> S[(SQLite<br/>state and audit)]
```

Observations stay separate from simulated desired state. [Overview](docs/OVERVIEW.md)

## What it is, and is not

This is a runnable evaluation release. It does **not** flash firmware, provision physical DPUs, run DPU containers or offload to DPU hardware. Isolation and steering are host-kernel enforcement on the node. Full matrix: [Status](docs/STATUS.md) · history: [Changelog](CHANGELOG.md).

## Documentation

| Topic | Pages |
|---|---|
| Start | [Overview](docs/OVERVIEW.md) · [Status](docs/STATUS.md) |
| Use | [Steering](docs/STEERING.md) · [AI](docs/AI.md) · [CLI and API](docs/API.md) |
| Operate | [Operations](docs/OPERATIONS.md) · [Hardware](docs/HARDWARE.md) · [eBPF](docs/EBPF.md) |
| Project | [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

## Licence

**Free** on up to 3 nodes for your own use, production included.\
**Free to evaluate** for 60 days on any number of nodes (not for production).\
**Anything else** needs a paid order: [pricing](https://zyvor.dev/pricing) · sales@zyvor.dev

Source-available under the [Zyvor Production Licence v2.0](LICENSE) with the
[Free Use Addendum](FREE-USE-ADDENDUM.md). Those files are the terms; this is a summary.
Earlier releases keep the licence they shipped with.
