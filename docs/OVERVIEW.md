# Duvora overview

Why teams use Duvora, traffic steering, AI traffic inspection, how it compares with DPF, and the console.

[Back to the README](../README.md)

## Why teams pick Duvora

| When this happens… | Duvora gives you… |
|---|---|
| The DPU lab is not ready, but the workflow has to be designed now | Four simulated BlueField devices with persistent service, isolation, upgrade and rollback workflows |
| A change goes out and nobody can say who approved what | Plans bound to their creator, expiring in five minutes, with idempotent apply and a JSON evidence trail |
| A rollback would overwrite someone else's later change | Snapshots with a revision guard: rollback refuses to clobber newer state |
| You need node isolation but cannot risk cutting off SSH | Shadow first, leased enforce, a kill switch, an agent fail-safe and a local override file |
| Kernel telemetry means another vendor's agent on every node | Duvora's own TCX and tracepoint programs, loaded through libbpf |
| Prompts, keys and customer data flow to LLM APIs unnoticed | LLM traffic inspection, shadow-AI discovery, artifact scans and an AI posture score |

![Capabilities at a glance: Inventory, Change, eBPF, Govern, Steering, AI security](ux/readme-capabilities.jpg)

---

## Steer every flow, safely

<img src="ux/anim/steering-flow.svg" alt="Animated traffic steering: packets matched against ordered rules and routed to bypass, allow, inspect or drop" width="100%">

Ordered 5-tuple rules end in **bypass**, **allow**, **inspect** or **drop**. A steer plan replays recent flows against the new set first. Shadow counts would-drops per rule, enforce is leased and falls back to shadow on its own, SSH and the control plane are always exempt, and rollback restores the previous set. Runs in the host kernel as `duvora_steer` (TCX), or in simulation. [Steering guide →](STEERING.md)

## See what talks to models

<img src="ux/anim/ai-inspect.svg" alt="Animated AI security: an LLM request is inspected, prompt injection and secrets are flagged and redacted" width="100%">

Inspect samples the start of each flow and flags prompt injection, secrets and personal data with redacted snippets. Around it: shadow-AI discovery, image and model scans that can gate deploys, threat-intel feeds, and playbooks that **draft** the block plan while a human applies it. [AI guide →](AI.md)

## One API, one audit trail

<img src="ux/anim/architecture.svg" alt="Animated architecture: console, CLI, bridges and agents talk to one authenticated API backed by SQLite state and audit" width="100%">

Observations stay separate from simulated desired state. Physical reports cannot overwrite simulator identities or grant enforcement. Job progress survives restart.

---

## Duvora vs NVIDIA DPF

Duvora is not a DPF replacement: it reads DPF's DPU objects and adds the operator workflow around them.

| | **Duvora** | **NVIDIA DPF** |
|---|---|---|
| Role | Operator workspace: inventory, plans, isolation, incidents, evidence | Provisioning and orchestration of BlueField DPUs and services |
| Try it without hardware | Yes, four simulated devices | Needs BlueField DPUs |
| Change control | Expiring actor-bound plans, typed confirmations, revision-guarded rollback | Kubernetes resources and controllers |
| DPU provisioning and firmware | Not implemented | Yes |
| **Choose DPF when** | | You provision BlueField DPUs and run DPU services in production |

## The console

<table>
<tr>
<td width="50%"><img src="ux/console-overview.jpg" alt="Overview: fleet pulse, DPU fleet and active incidents"><br/><sub><b>Overview</b>: fleet pulse, devices, incidents</sub></td>
<td width="50%"><img src="ux/console-steering.jpg" alt="Steering: rule sets, shadow verdicts and a rule test"><br/><sub><b>Steering</b>: shadow verdicts, "which rule wins?"</sub></td>
</tr>
<tr>
<td><img src="ux/console-ai-traffic.jpg" alt="AI traffic: LLM endpoints and findings"><br/><sub><b>AI traffic</b>: endpoints, findings, coverage</sub></td>
<td><img src="ux/console-report.jpg" alt="Report: shift briefing with AI posture"><br/><sub><b>Report</b>: shift briefing and AI posture</sub></td>
</tr>
</table>
