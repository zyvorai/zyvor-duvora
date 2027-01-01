# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Change control: maintenance windows, alert silences and optional two-person approval.

Windows gate plan apply only. Safety actions (steering bypass, the kill switch and job rollback)
are never held back by a window. A device named by any enabled window is "windowed": a plan that
targets it applies only while one of those windows is open, unless an administrator overrides it
with a reason, which is audited. A window that has ended keeps restricting its devices until it is
deleted or disabled, so a forgotten window fails closed."""
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from .common import Problem, canonical, name

SCHEMA = """
CREATE TABLE IF NOT EXISTS maintenance_windows(id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS silences(id TEXT PRIMARY KEY, expires REAL NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS plan_approvals(plan TEXT PRIMARY KEY, approver TEXT NOT NULL, ts REAL NOT NULL);
"""
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
SILENCE_MAX_HOURS = 30 * 24
SILENCE_KEEP = 30 * 86400
APPROVAL_PLAN_TTL = 1800


def parse_instant(value, field):
    if not isinstance(value, str) or len(value) > 40:
        raise Problem(f"{field} must be an ISO-8601 time with a timezone, such as 2027-01-31T22:00:00Z")
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise Problem(f"{field} must be an ISO-8601 time with a timezone, such as 2027-01-31T22:00:00Z") from None
    if when.tzinfo is None:
        raise Problem(f"{field} needs a timezone, such as a trailing Z")
    return when.astimezone(timezone.utc)


def clean_reason(value, field="reason", minimum=3):
    if not isinstance(value, str) or not minimum <= len(value.strip()) <= 300:
        raise Problem(f"{field} must contain {minimum}–300 characters")
    return value.strip()


def device_list(value, field="devices", required=True):
    if not isinstance(value, list) or len(value) > 500 or (required and not value):
        raise Problem(f"{field} must list 1–500 device ids")
    for item in value:
        name(item, "device id")
    return sorted(set(value))


def validate_window(ident, body):
    name(ident, "window id")
    if not isinstance(body, dict) or set(body) - {"name", "enabled", "devices", "weekly", "start", "end"}:
        raise Problem("A window has name, enabled, devices and either weekly or start and end")
    label = body.get("name", ident)
    if not isinstance(label, str) or not 1 <= len(label) <= 100:
        raise Problem("name must be 1–100 characters")
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        raise Problem("enabled must be true or false")
    out = {"id": ident, "name": label, "enabled": enabled, "devices": device_list(body.get("devices"))}
    weekly, once = body.get("weekly"), "start" in body or "end" in body
    if (weekly is None) == (not once):
        raise Problem("Give either weekly (days, start, end in UTC) or a one-off start and end")
    if once:
        start, end = parse_instant(body.get("start"), "start"), parse_instant(body.get("end"), "end")
        if end <= start:
            raise Problem("end must be after start")
        out.update(start=start.strftime("%Y-%m-%dT%H:%M:%SZ"), end=end.strftime("%Y-%m-%dT%H:%M:%SZ"))
        return out
    if not isinstance(weekly, dict) or set(weekly) != {"days", "start", "end"}:
        raise Problem("weekly needs days, start and end")
    days = weekly["days"]
    if not isinstance(days, list) or not days or any(d not in DAYS for d in days):
        raise Problem("weekly.days must list days from " + ", ".join(DAYS))
    for key in ("start", "end"):
        if not isinstance(weekly[key], str) or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", weekly[key]):
            raise Problem(f"weekly.{key} must be HH:MM in UTC")
    if weekly["start"] == weekly["end"]:
        raise Problem("weekly.start and weekly.end must differ")
    out["weekly"] = {"days": [d for d in DAYS if d in days], "start": weekly["start"], "end": weekly["end"]}
    return out


def window_open(window, now):
    """Whether a window is open at `now` (epoch seconds). Weekly windows may cross midnight UTC."""
    at = datetime.fromtimestamp(now, timezone.utc)
    if "weekly" not in window:
        return parse_instant(window["start"], "start") <= at < parse_instant(window["end"], "end")
    w = window["weekly"]
    minute = at.hour * 60 + at.minute
    start, end = (int(w[k][:2]) * 60 + int(w[k][3:]) for k in ("start", "end"))
    today, yesterday = DAYS[at.weekday()], DAYS[(at - timedelta(days=1)).weekday()]
    if start < end:
        return today in w["days"] and start <= minute < end
    return (today in w["days"] and minute >= start) or (yesterday in w["days"] and minute < end)


class ChangeControlMixin:
    def init_change_control(self):
        self.db.executescript(SCHEMA)
        self.two_person = os.environ.get("DUVORA_TWO_PERSON", "") == "1"

    # Maintenance windows ---------------------------------------------------------------------------
    def windows(self, now=None):
        now = now or time.time()
        with self.lock:
            found = [json.loads(r[0]) for r in self.db.execute("SELECT body FROM maintenance_windows ORDER BY id")]
        return [{**w, "open": w["enabled"] and window_open(w, now)} for w in found]

    def put_window(self, actor, ident, body):
        window = validate_window(ident, body)
        with self.transaction():
            existed = self.db.execute("SELECT 1 FROM maintenance_windows WHERE id=?", (ident,)).fetchone()
            self.db.execute("INSERT INTO maintenance_windows VALUES(?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                            (ident, canonical(window)))
            self.event(actor, "window.updated" if existed else "window.created", window)
        return window

    def delete_window(self, actor, ident):
        with self.transaction():
            if not self.db.execute("DELETE FROM maintenance_windows WHERE id=?", (ident,)).rowcount:
                raise Problem("Maintenance window not found", 404)
            self.event(actor, "window.deleted", {"id": ident})
        return {"deleted": ident}

    def window_status(self, devices, now=None):
        """{device: {"open": bool, "windows": [ids]}} for the windowed devices among `devices`."""
        status = {}
        for w in self.windows(now):
            if not w["enabled"]:
                continue
            for ident in set(w["devices"]) & set(devices):
                s = status.setdefault(ident, {"open": False, "windows": []})
                s["windows"].append(w["id"])
                s["open"] = s["open"] or w["open"]
        return status

    # Alert silences --------------------------------------------------------------------------------
    def silences(self, now=None, include_expired=False):
        now = now or time.time()
        with self.lock:
            rows = self.db.execute("SELECT body FROM silences WHERE expires>? ORDER BY expires",
                                   (0 if include_expired else now,)).fetchall()
        return [{**s, "active": s["expires"] > now} for s in (json.loads(r[0]) for r in rows)]

    @staticmethod
    def validate_silence(body):
        """The checked fields of a silence request."""
        if not isinstance(body, dict) or set(body) - {"rule", "device", "hours", "reason"}:
            raise Problem("A silence has rule, device, hours and reason")
        rule, device = body.get("rule") or "*", body.get("device") or "*"
        for value, field in ((rule, "rule"), (device, "device")):
            if value != "*":
                name(value, field)
        if rule == "*" and device == "*":
            raise Problem("A silence needs a rule, a device or both")
        hours = body.get("hours")
        if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not 0 < hours <= SILENCE_MAX_HOURS:
            raise Problem(f"hours must be above 0 and at most {SILENCE_MAX_HOURS}")
        return {"rule": rule, "device": device, "hours": hours, "reason": clean_reason(body.get("reason"))}

    def add_silence(self, actor, body):
        checked = self.validate_silence(body)
        rule, now = checked["rule"], time.time()
        silence = {"id": secrets.token_hex(8), "rule": rule, "device": checked["device"], "reason": checked["reason"],
                   "created": now, "expires": now + checked["hours"] * 3600, "created_by": actor}
        with self.transaction():
            if rule != "*" and not self.db.execute("SELECT 1 FROM alert_rules WHERE id=?", (rule,)).fetchone():
                raise Problem("Alert rule not found", 404)
            self.db.execute("INSERT INTO silences VALUES(?,?,?)", (silence["id"], silence["expires"], canonical(silence)))
            self.event(actor, "silence.created", silence)
        return silence

    def delete_silence(self, actor, ident):
        with self.transaction():
            if not self.db.execute("DELETE FROM silences WHERE id=?", (ident,)).rowcount:
                raise Problem("Silence not found", 404)
            self.event(actor, "silence.deleted", {"id": ident})
        return {"deleted": ident}

    def mark_silenced(self, incidents):
        """Add `silenced` to unresolved incidents an active silence covers. Incidents are still recorded."""
        active = self.silences()
        if not active:
            return incidents
        jobs = {j["id"]: j["spec"]["devices"] for j in self.rows("jobs")}
        for inc in incidents:
            if inc["state"] == "resolved":
                continue
            targets = jobs.get(inc["target"], [inc["target"]])
            for s in active:
                if s["rule"] in ("*", inc["rule"]) and (s["device"] == "*" or s["device"] in targets):
                    inc["silenced"] = {"id": s["id"], "reason": s["reason"], "expires": s["expires"]}
                    break
        return incidents

    # Two-person approval ---------------------------------------------------------------------------
    def approval(self, plan_id):
        row = self.db.execute("SELECT approver, ts FROM plan_approvals WHERE plan=?", (plan_id,)).fetchone()
        return {"approver": row["approver"], "time": row["ts"]} if row else None

    def approve(self, actor, via, ident):
        if not self.two_person:
            raise Problem("Two-person approval is not enabled on this server", 409)
        if via not in {"session", "token"}:
            raise Problem("Approval needs a named administrator, not an access key", 403)
        with self.transaction():
            row = self.db.execute("SELECT * FROM plans WHERE id=?", (ident,)).fetchone()
            if not row:
                raise Problem("Plan not found", 404)
            if row["actor"] == actor:
                raise Problem("A different administrator must approve this plan", 403)
            if row["job"]:
                raise Problem("Plan was already applied", 409)
            if row["expires"] < time.time():
                raise Problem("Plan expired; create a fresh preview", 409)
            if not self.approval(ident):
                self.db.execute("INSERT INTO plan_approvals VALUES(?,?,?)", (ident, actor, time.time()))
                p = json.loads(row["body"])
                self.event(actor, "plan.approved", {"id": ident, "creator": row["actor"], "action": p["spec"]["action"],
                                                    "devices": p["spec"]["devices"]})
            return {"id": ident, "approval": self.approval(ident)}

    def pending_plans(self):
        """Unapplied, unexpired plans, newest first, with approval and window state."""
        now = time.time()
        with self.lock:
            rows = self.db.execute("SELECT id, actor, body FROM plans WHERE job IS NULL AND expires>? ORDER BY expires DESC LIMIT 100",
                                   (now,)).fetchall()
            return [{**json.loads(r["body"]), "creator": r["actor"], "approval": self.approval(r["id"]),
                     "approval_required": self.two_person, "windows": self.window_status(json.loads(r["body"])["spec"]["devices"], now)}
                    for r in rows]

    def approval_blocker(self, actor, row):
        """Why a plan may not be applied yet under two-person approval, or None."""
        if not self.two_person:
            return None
        approval = self.approval(row["id"])
        if not approval:
            return "A different administrator must approve this plan before it can be applied"
        # Playbook drafts have no human creator, so the approver must differ from whoever applies.
        if row["actor"].startswith("playbook:") and approval["approver"] == actor:
            return "Someone other than the approver must apply a playbook draft"
        user = self.db.execute("SELECT role, disabled FROM users WHERE username=?", (approval["approver"],)).fetchone()
        if not user or user["role"] != "admin" or user["disabled"]:
            return "The approver is no longer an active administrator; create a fresh preview"
        return None

    def prune_change_control(self, now):
        """Caller holds the transaction."""
        return (self.db.execute("DELETE FROM silences WHERE expires<?", (now - SILENCE_KEEP,)).rowcount
                + self.db.execute("DELETE FROM plan_approvals WHERE plan NOT IN (SELECT id FROM plans)").rowcount)
