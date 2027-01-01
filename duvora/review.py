# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Risk review of a plan before it is applied. Local checks of what Duvora has recorded, with an
optional model-written summary. It informs the person applying or approving; it gates nothing."""
import json
import time

from .common import Problem

RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
CHECKS = ("blockers", "preview freshness", "approval", "maintenance windows", "open incidents", "active and failed jobs",
          "drift", "device health", "flow replay", "scope")


class ReviewMixin:
    def review_plan(self, ident, use_llm=False, actor=None):
        now = time.time()
        findings = []

        def add(severity, code, text):
            findings.append({"severity": severity, "id": code, "text": text})

        with self.lock:
            row = self.db.execute("SELECT * FROM plans WHERE id=?", (ident,)).fetchone()
            if not row:
                raise Problem("Plan not found", 404)
            p = json.loads(row["body"])
            spec, targets = p["spec"], p["spec"]["devices"]
            devices = {d["id"]: d for d in self.rows("devices")}
            if row["job"]:
                add("info", "applied", "This plan was already applied.")
            elif row["expires"] < now:
                add("high", "expired", "The preview has expired; create a fresh one.")
            if p["blockers"]:
                add("high", "blocked", "Blocked: " + "; ".join(p["blockers"]))
            missing = [x for x in targets if x not in devices]
            if missing:
                add("high", "missing-device", "No longer in inventory: " + ", ".join(missing))
            elif not row["job"] and self.fingerprint(targets, self.fingerprint_kind(p)) != row["fingerprint"]:
                add("high", "stale-preview", "Device state changed since this preview; apply would be refused.")
            if self.two_person and not row["job"]:
                approval = self.approval(ident)
                add("info", "approval", f"Approved by {approval['approver']}." if approval else "Waiting for a second administrator.")
            windows = self.window_status(targets, now)
            closed = sorted(d for d, s in windows.items() if not s["open"])
            if closed:
                add("high", "window-closed", "Outside the maintenance window: " + ", ".join(closed) + ". Apply needs an override reason.")
            unwindowed = [x for x in targets if x not in windows]
            if unwindowed:
                add("info", "no-window", f"No maintenance window limits {', '.join(unwindowed[:5])}.")
            jobs = self.rows("jobs")
            job_targets = {j["id"]: j["spec"]["devices"] for j in jobs}
            for inc in self.incidents("active"):
                hit = sorted(set(job_targets.get(inc["target"], [inc["target"]])) & set(targets))
                if hit:
                    add("high" if inc["severity"] == "critical" else "medium", "open-incident",
                        f"Open {inc['severity']} incident: {inc['title']}" + (" (silenced)" if "silenced" in inc else ""))
            for j in jobs:
                shared = sorted(set(j["spec"]["devices"]) & set(targets))
                if not shared or j["id"] == row["job"]:
                    continue
                if j["state"] in ("queued", "running"):
                    add("high", "active-job", f"A {j['action']} job is still {j['state']} on {', '.join(shared)}.")
                elif j["state"] == "failed" and now - j["created"] < 86400:
                    add("medium", "recent-failure", f"A {j['action']} job failed on {', '.join(shared)} in the last 24 hours.")
            for d in self.drift()["devices"]:
                if d["id"] not in targets:
                    continue
                for part in ("isolation", "steering"):
                    if d[part]["status"] == "drift":
                        add("medium", "drift", f"{d['id']} {part} differs from what Duvora asked for: {d[part]['detail']}")
                    elif d[part]["status"] == "unknown":
                        add("medium", "drift-unknown", f"{d['id']} {part}: {d[part]['detail'] or 'no observation'}, so drift is unknown.")
            for x in targets:
                d = devices.get(x)
                if not d:
                    continue
                stale = d["source"] != "simulator" and now - d["last_seen"] > 120
                if stale or d["health"] != "healthy":
                    add("medium", "health", f"{x} health is {'stale' if stale else d['health']}.")
            sites = sorted({devices[x]["site"] for x in targets if x in devices})
            if len(targets) >= 10 or len(sites) > 1:
                add("medium", "scope", f"{len(targets)} devices across {len(sites)} site(s) change together.")
        enforce = spec.get("stage") == "enforce"
        if enforce:
            add("high", "enforce", "Enforce stage: traffic outside the rules is dropped.")
        self._review_replay(p, targets, enforce, add)
        findings.sort(key=lambda f: -RANK[f["severity"]])
        level = next((f["severity"] for f in findings if f["severity"] != "info"), "none")
        out = {"plan": ident, "action": spec["action"], "devices": targets, "level": level, "findings": findings,
               "checks": list(CHECKS), "generated": now,
               "narrative": (f"{sum(f['severity'] != 'info' for f in findings)} point(s) to check before applying."
                             if level != "none" else "These checks found no risk. They cover only what Duvora has recorded."),
               "narrative_source": "template"}
        if use_llm and self.llm:
            try:
                if actor:
                    self.model_rate(actor)
                out["narrative"] = self.llm_text(
                    "Summarize for the person about to approve or apply this plan, in at most 5 sentences: the biggest risks "
                    "first and what to check. Use only the findings. Do not say it is safe and do not recommend overriding anything.",
                    {"spec": spec, "mode": p["mode"], "findings": findings})
                out["narrative_source"] = "llm"
            except Problem as exc:
                out["narrative_error"] = str(exc)
        return out

    def _review_replay(self, p, targets, enforce, add):
        shadow = p.get("shadow") or {}
        action = p["spec"]["action"]
        severity = "high" if enforce else "medium"
        for x in targets:
            r = shadow.get(x)
            if r is None:
                if action == "isolate" or action == "steer":
                    add("medium", "no-replay", f"{x}: no recorded flows to replay, so the traffic impact is unknown.")
                continue
            if not r.get("flows"):
                add("medium", "no-replay", f"{x}: the replay had no flows, so the traffic impact is unknown.")
            elif "actions" in r:
                dropped = r["actions"]["drop"]
                if dropped["flows"]:
                    add(severity, "replay-drop", f"{x}: {dropped['flows']} of {r['flows']} replayed flows match a drop rule ({r.get('source')}).")
            elif r.get("would_block_flows"):
                add(severity, "replay-drop", f"{x}: {r['would_block_flows']} of {r['flows']} recent flows fall outside the allow-list.")
