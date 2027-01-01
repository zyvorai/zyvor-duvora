# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Working an incident: assignee, notes and a timeline."""
import json
import time

from .common import Problem, canonical

SCHEMA = """
CREATE TABLE IF NOT EXISTS incident_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT NOT NULL, ts REAL NOT NULL,
  actor TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS incident_events_incident ON incident_events(incident, seq);
"""
NOTE_MAX = 2000
NOTES_PER_INCIDENT = 500


class IncidentNotesMixin:
    def init_incident_notes(self):
        self.db.executescript(SCHEMA)

    def incident(self, ident):
        row = self.db.execute("SELECT body FROM incidents WHERE id=?", (ident,)).fetchone()
        if not row:
            raise Problem("Incident not found", 404)
        return json.loads(row[0])

    def _incident_event(self, ident, actor, kind, text):
        """Caller holds the transaction."""
        return self.db.execute("INSERT INTO incident_events(incident,ts,actor,kind,text) VALUES(?,?,?,?,?)",
                               (ident, time.time(), actor, kind, text)).lastrowid

    def incident_detail(self, ident):
        """The incident and everything that happened to it, oldest first."""
        with self.lock:
            inc = self.mark_silenced([self.incident(ident)])[0]
            timeline = [{"time": inc["opened"], "actor": "alerts", "kind": "opened", "text": inc["title"]}]
            if inc.get("acknowledged_by"):
                # Incidents acknowledged before this release carry no acknowledgement time.
                timeline.append({"time": inc.get("acknowledged_at"), "actor": inc["acknowledged_by"], "kind": "acknowledged", "text": ""})
            timeline += [{"time": r["ts"], "actor": r["actor"], "kind": r["kind"], "text": r["text"]}
                         for r in self.db.execute("SELECT * FROM incident_events WHERE incident=? ORDER BY seq", (ident,))]
            for run in self.playbook_runs(incident=ident):
                timeline.append({"time": run["created"], "actor": f"playbook:{run['playbook']}", "kind": "playbook",
                                 "text": f"Ran {run['name']}; drafted {len(run['plans'])} plan(s)"})
            if inc.get("resolved_at"):
                timeline.append({"time": inc["resolved_at"], "actor": inc["resolved_by"], "kind": "resolved", "text": ""})
        timeline.sort(key=lambda e: e["time"] if e["time"] is not None else inc["opened"])
        return {"incident": inc, "timeline": timeline}

    def add_note(self, actor, ident, body):
        if not isinstance(body, dict) or set(body) != {"text"}:
            raise Problem("Provide text")
        text = body["text"]
        if not isinstance(text, str) or not 1 <= len(text.strip()) <= NOTE_MAX:
            raise Problem(f"A note must contain 1–{NOTE_MAX} characters")
        with self.transaction():
            self.incident(ident)
            if self.db.execute("SELECT count(*) FROM incident_events WHERE incident=?", (ident,)).fetchone()[0] >= NOTES_PER_INCIDENT:
                raise Problem("This incident has too many entries", 409)
            seq = self._incident_event(ident, actor, "note", text.strip())
            self.event(actor, "incident.note-added", {"id": ident, "note": seq})
        return self.incident_detail(ident)

    def assign(self, actor, ident, body):
        if not isinstance(body, dict) or set(body) != {"assignee"}:
            raise Problem("Provide assignee (a username, or null to clear)")
        assignee = body["assignee"]
        if assignee is not None and not isinstance(assignee, str):
            raise Problem("assignee must be a username or null")
        with self.transaction():
            inc = self.incident(ident)
            if assignee is not None and self.user(assignee)["disabled"]:
                raise Problem("That user is disabled", 409)
            if inc.get("assignee") != assignee:
                inc.update(assignee=assignee, updated=time.time())
                self.db.execute("UPDATE incidents SET body=? WHERE id=?", (canonical(inc), ident))
                self._incident_event(ident, actor, "assigned", assignee or "unassigned")
                self.event(actor, "incident.assigned", {"id": ident, "assignee": assignee})
        return self.incident_detail(ident)

    def prune_incident_events(self):
        """Caller holds the transaction."""
        return self.db.execute("DELETE FROM incident_events WHERE incident NOT IN (SELECT id FROM incidents)").rowcount
