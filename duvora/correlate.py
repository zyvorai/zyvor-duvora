# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Incidents that belong together, similar past ones, and a drafted post-incident report. Computed
locally from stored incidents; a model, when configured, may add a labelled summary to the report."""
import json
import re
import time
from datetime import datetime, timezone

from .common import Problem

CORRELATE_SECONDS = 900
SIMILAR_MIN = 4
WORDS = re.compile(r"[a-z_][a-z_]{3,}")


def _words(inc):
    return set(WORDS.findall(f"{inc['title']} {inc['detail']}".lower()))


def _when(ts):
    return "unknown" if ts is None else datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _line(text, limit=500):
    return " ".join(str(text).split())[:limit]


class CorrelateMixin:
    def _places(self):
        return {d["id"]: (d["host"], d["site"]) for d in self.rows("devices")}

    def incident_correlations(self):
        """Groups of active incidents opened close together on the same target or host, or one rule across a site."""
        with self.lock:
            active = sorted(self.incidents("active"), key=lambda i: i["opened"])[-300:]
            places = self._places()
        parent = list(range(len(active)))

        def root(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        reasons = {}
        for a in range(len(active)):
            for b in range(a + 1, len(active)):
                x, y = active[a], active[b]
                if y["opened"] - x["opened"] > CORRELATE_SECONDS:
                    break
                px, py = places.get(x["target"]), places.get(y["target"])
                why = ("same target " + x["target"] if x["target"] == y["target"] else
                       "same host " + px[0] if px and py and px[0] == py[0] else
                       f"{x['rule']} across site {px[1]}" if px and py and px[1] == py[1] and x["rule"] == y["rule"] else None)
                if why:
                    parent[root(b)] = root(a)
                    reasons.setdefault(a, set()).add(why)
        groups = {}
        for i, inc in enumerate(active):
            groups.setdefault(root(i), []).append(i)
        out = []
        for members in groups.values():
            if len(members) < 2:
                continue
            found = [active[i] for i in members]
            out.append({"first_opened": found[0]["opened"], "shared": sorted(set().union(*(reasons.get(i, set()) for i in members))),
                        "incidents": [{k: i[k] for k in ("id", "rule", "target", "severity", "title", "state", "opened")} for i in found]})
        return {"groups": sorted(out, key=lambda g: -g["first_opened"]), "suggestion": True,
                "note": f"Opened within {CORRELATE_SECONDS // 60} minutes of each other with something in common. "
                        "That is a hint, not proof of one cause."}

    def similar_incidents(self, ident, limit=5):
        with self.lock:
            inc = self.incident(ident)
            places = self._places()
            others = [json.loads(r[0]) for r in
                      self.db.execute("SELECT body FROM incidents WHERE id!=? AND opened<=? ORDER BY opened DESC LIMIT 2000",
                                      (ident, inc["opened"]))]
            words, here, found = _words(inc), places.get(inc["target"]), []
            for other in others:
                score, why = 0.0, []
                if other["rule"] == inc["rule"]:
                    score += 3
                    why.append("same rule")
                there = places.get(other["target"])
                if other["target"] == inc["target"]:
                    score += 2
                    why.append("same target")
                elif here and there and here[0] == there[0]:
                    score += 1
                    why.append("same host")
                theirs = _words(other)
                overlap = len(words & theirs) / len(words | theirs) if words | theirs else 0
                if overlap >= 0.3:
                    score += 2 * overlap
                    why.append("similar wording")
                if score >= SIMILAR_MIN:
                    found.append((score, other, why))
            found.sort(key=lambda x: (-x[0], -x[1]["opened"]))
            out = []
            for score, other, why in found[:limit]:
                notes = [r[0] for r in self.db.execute(
                    "SELECT text FROM incident_events WHERE incident=? AND kind='note' ORDER BY seq DESC LIMIT 3", (other["id"],))]
                out.append({**{k: other[k] for k in ("id", "rule", "target", "severity", "title", "state", "opened")},
                            "score": round(score, 2), "why": why, "resolved_by": other.get("resolved_by"),
                            "duration_seconds": round(other["resolved_at"] - other["opened"]) if other.get("resolved_at") else None,
                            "notes": notes[::-1]})
        return {"incident": ident, "similar": out, "suggestion": True}

    def postmortem(self, ident, use_llm=False, actor=None):
        """A Markdown draft for a person to finish. What Duvora does not record is left to fill in."""
        detail = self.incident_detail(ident)
        inc, timeline = detail["incident"], detail["timeline"]
        evidence = self.incident_evidence(ident)
        similar = self.similar_incidents(ident)["similar"]
        duration = f"{round((inc['resolved_at'] - inc['opened']) / 60, 1)} minutes" if inc.get("resolved_at") else "still open"
        resolved = inc.get("resolved_by")
        lines = [f"# Post-incident report (draft): {_line(inc['title'])}", "",
                 "Drafted by Duvora from its records. Check it and fill in the gaps before sharing.", "",
                 "## Facts", "",
                 f"- Incident: {inc['id']} ({inc['rule']}, {inc['severity']})",
                 f"- Target: {inc['target']}",
                 f"- Opened: {_when(inc['opened'])}",
                 f"- Resolved: {_when(inc.get('resolved_at')) if resolved else 'not yet'}"
                 + (" (the condition cleared by itself)" if resolved == "alerts" else f" by {resolved}" if resolved else ""),
                 f"- Duration: {duration}",
                 f"- Assignee: {inc.get('assignee') or 'nobody'}",
                 f"- Last detail: {_line(inc['detail'])}"]
        summary_at = len(lines)
        lines += ["", "## Impact", "", "Not recorded by Duvora. To be filled in.", "", "## Timeline", ""]
        lines += [f"- {_when(e['time'])} | {e['actor']} | {e['kind']}" + (f" | {_line(e['text'])}" if e["text"] else "") for e in timeline]
        lines += ["", "## Possible causes (suggested by rules, not confirmed)", ""]
        lines += [f"- ({h['confidence']}) {_line(h['text'])}" for h in evidence["hypotheses"]]
        lines += ["", "## Changes nearby", ""]
        lines += [f"- {_when(j['created'])}: {j['action']} {j['state']} (job {j['id']})" for j in evidence["jobs"]] or ["- None recorded."]
        lines += ["", "## Similar earlier incidents", ""]
        lines += [f"- {_when(s['opened'])}: {_line(s['title'])} ({', '.join(s['why'])})" for s in similar] or ["- None found."]
        lines += ["", "## Root cause", "", "To be filled in.", "", "## Follow-up actions", "", "To be filled in.", ""]
        source, error = "template", None
        if use_llm and self.llm:
            try:
                if actor:
                    self.model_rate(actor)
                text = self.llm_text(
                    "Write the summary section of a post-incident report in at most 6 sentences of plain prose. Use only the data. "
                    "Say what is unknown. Do not state a root cause as fact.",
                    {"incident": inc, "timeline": timeline[-50:], "hypotheses": evidence["hypotheses"], "jobs": evidence["jobs"]})
                lines[summary_at:summary_at] = ["", "## Summary (written by a language model; verify)", "", text]
                source = "llm"
            except Problem as exc:
                error = str(exc)
        return {"incident": ident, "markdown": "\n".join(lines), "source": source, "suggestion": True, "generated": time.time(),
                **({"error": error} if error else {})}
