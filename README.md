<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/social/duvora-banner-dark.png">
  <img src="docs/social/duvora-banner-light.png" width="840" alt="Duvora: plans, isolation and evidence for DPUs. Try it on four simulated BlueField devices.">
</picture>

[![CI](https://github.com/zyvorai/zyvor-duvora/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-duvora/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-duvora?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-duvora/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](docs/OVERVIEW.md) &nbsp;·&nbsp; [API](docs/API.md) &nbsp;·&nbsp; [Operations](docs/OPERATIONS.md) &nbsp;·&nbsp; [Website](https://zyvor.dev/duvora)

</div>

![The console overview: fleet pulse, DPU fleet and active incidents](docs/ux/console-overview.jpg)

## Quickstart

Needs Python 3.11 or later and Node.js with npm (to build the console).

```bash
git clone https://github.com/zyvorai/zyvor-duvora.git && cd zyvor-duvora
make web && python3 -m duvora.server --demo
```

Open <http://127.0.0.1:8787> and sign in as **admin / Admin@321**. This is the default password: change it under Govern, Users. Four simulated BlueField devices appear. Deploy to k3s with `./scripts/deploy-remote.sh user@host`, or see [Operations](docs/OPERATIONS.md).

## What you get

| Feature | What it does |
|---|---|
| **Fleet workflows** | Service, isolation, upgrade and rollback on four simulated BlueField devices; read-only PCI and DPF inventory. [Hardware](docs/HARDWARE.md) |
| **Plans and evidence** | Plans bound to their creator, expiring in five minutes, with idempotent apply and a JSON evidence trail. |
| **Safe rollback** | Snapshots with a revision guard: rollback refuses to overwrite newer state. |
| **Node isolation** | Shadow first, leased enforce, a kill switch, an agent fail-safe and a local override file. |
| **Traffic steering** | Ordered 5-tuple rules: bypass, allow, inspect or drop, in the host kernel or in simulation. [Steering](docs/STEERING.md) |
| **eBPF telemetry** | Duvora's own TCX and tracepoint programs, loaded through libbpf. [eBPF](docs/EBPF.md) |
| **AI traffic inspection** | Flags prompt injection, secrets and personal data in sampled LLM traffic; shadow-AI discovery and artifact scans. [AI](docs/AI.md) |

## What it is, and is not

This is a runnable evaluation release. It does **not** flash firmware, provision physical DPUs, run DPU containers or offload to DPU hardware. Isolation and steering are host-kernel enforcement on the node. Full matrix: [Status](docs/STATUS.md) · history: [Changelog](CHANGELOG.md).

## Documentation

| Topic | Pages |
|---|---|
| Start | [Overview](docs/OVERVIEW.md) · [Status](docs/STATUS.md) |
| Use | [Steering](docs/STEERING.md) · [AI](docs/AI.md) · [CLI and API](docs/API.md) |
| Operate | [Operations](docs/OPERATIONS.md) · [Hardware](docs/HARDWARE.md) · [eBPF](docs/EBPF.md) |
| Project | [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) |

## Support

Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Zyvor Enterprise (supported releases, SLAs, a named contact and enterprise features) is separate: sales@zyvor.dev.

## License and support

**Free, with no order** ([Duvora Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

Source-available under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`; see [NOTICE](NOTICE)). Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed. **Zyvor Enterprise** adds supported releases, upgrade guidance, priority incident triage, a named technical contact and 24x7 critical intake: [plans](docs/SUBSCRIPTION-MODEL.md) · [pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=duvora&utm_campaign=readme_license) · [sales@zyvor.dev](mailto:sales@zyvor.dev) · [buy / get a quote](https://zyvor.dev/buy). Support from USD 600 per node per year (INR 59,999 incl. GST in India) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

**Price:** INR 59,999 per DPU per year incl. 18% GST in India; US$605 per DPU per year excl. tax elsewhere. Buy: [zyvor.dev/buy](https://zyvor.dev/buy). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo.
