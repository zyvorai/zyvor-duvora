# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Desired versus observed state per device, for isolation, steering and services. Read-only.

Statuses: drift (observation disagrees with intent), unknown (no fresh observation to compare),
in-sync (a fresh observation agrees), simulated (model only, nothing to observe) and none
(nothing requested and nothing reported). Nothing is ever reported in sync without an observation."""
import time

from .ebpf import NATIVE_FRESH

ORDER = ("drift", "unknown", "in-sync", "simulated", "none")


def part(status, desired=None, observed=None, detail=""):
    return {"status": status, "desired": desired, "observed": observed, "detail": detail}


class DriftMixin:
    def isolation_drift(self, d, now):
        ni = d.get("netra_isolation")
        if d["source"] == "simulator":
            if not d["policy_ids"]:
                return part("none")
            return part("simulated", {"policies": d["policy_ids"]}, None, "Simulation model only; no packets are filtered")
        e = d.get("ebpf") or {}
        seen = e.get("isolation")
        fresh = bool(e) and not e.get("stale") and now - (e.get("updated") or 0) < NATIVE_FRESH
        desired = None if not ni else {"stage": ni["stage"], "policy_id": ni["policy_id"], "revision": ni.get("revision")}
        observed = None if not seen else {k: seen.get(k) for k in ("mode", "policy_id", "revision", "applied_revision", "demoted", "unavailable")}
        if not fresh:
            return part("unknown", desired, observed, "No fresh eBPF observation") if ni else part("none")
        if not ni:
            if seen and seen.get("mode") not in (None, "", "off"):
                return part("drift", None, observed, "The node reports isolation that Duvora did not request")
            return part("none", None, observed)
        if not seen:
            return part("drift", desired, None, "The node reports no isolation")
        if seen.get("unavailable") or seen.get("agent_stale"):
            return part("unknown", desired, observed, seen.get("unavailable") or "The node agent is stale")
        differences = []
        if seen.get("policy_id") != ni["policy_id"]:
            differences.append("a different policy is loaded")
        if seen.get("mode") != ni["stage"]:
            differences.append(f"mode is {seen.get('mode')}, requested {ni['stage']}")
        applied = seen.get("applied_revision")
        if applied is not None and ni.get("revision") is not None and applied != ni["revision"]:
            differences.append(f"applied revision {applied}, requested {ni['revision']}")
        return part("drift" if differences else "in-sync", desired, observed, "; ".join(differences))

    def steering_drift(self, d, now, sets):
        s, status = d.get("steering"), d.get("steering_status") or {}
        note = ""
        if s and sets.get(s["ruleset"]) not in (None, s["digest"]):
            note = "The saved rule set has changed since it was applied"
        desired = None if not s else {"ruleset": s["ruleset"], "stage": s["stage"], "bypass": bool((s.get("bypass") or {}).get("engaged")),
                                      "revision": s.get("revision")}
        if d["source"] == "simulator":
            if not s:
                return part("none")
            return part("simulated", desired, None, "; ".join(x for x in ("Simulation model only", note) if x))
        observed = None if not status else {k: status.get(k) for k in
                                            ("ruleset", "effective_mode", "applied_revision", "bypass", "attached", "demoted")}
        fresh = bool(status) and now - status.get("updated", 0) < NATIVE_FRESH
        loaded = fresh and status.get("effective_mode") not in (None, "", "off")
        if not s:
            if loaded:
                return part("drift", None, observed, "The node is steering although Duvora did not request it")
            return part("none", None, observed)
        if not fresh:
            return part("unknown", desired, observed, "No fresh steering observation")
        differences = []
        if not status.get("attached"):
            differences.append("the steering program is not attached")
        if status.get("ruleset") != s["ruleset"]:
            differences.append("a different rule set is loaded")
        if status.get("effective_mode") != s["stage"]:
            differences.append(f"mode is {status.get('effective_mode')}, requested {s['stage']}")
        if bool(status.get("bypass")) != desired["bypass"]:
            differences.append("bypass differs")
        if s.get("revision") is not None and status.get("applied_revision") != s["revision"]:
            differences.append(f"applied revision {status.get('applied_revision')}, requested {s['revision']}")
        return part("drift" if differences else "in-sync", desired, observed, "; ".join(differences + ([note] if note else [])))

    def service_drift(self, d):
        wanted = [{"name": x["name"], "image": x["image"]} for x in d["services"]]
        if not wanted:
            return part("none")
        if d["source"] == "simulator":
            return part("simulated", wanted, None, "Recorded by the simulator; no container is launched")
        return part("unknown", wanted, None, "Duvora has no service runtime observation")

    def drift(self):
        now = time.time()
        with self.lock:
            sets = {s["id"]: s["digest"] for s in self.steering_sets()}
            devices = []
            for d in self.rows("devices"):
                parts = {"isolation": self.isolation_drift(d, now), "steering": self.steering_drift(d, now, sets),
                         "services": self.service_drift(d)}
                devices.append({"id": d["id"], "host": d["host"], "source": d["source"],
                                "status": min((p["status"] for p in parts.values()), key=ORDER.index), **parts})
        return {"generated": now, "summary": {s: sum(x["status"] == s for x in devices) for s in ORDER}, "devices": devices}
