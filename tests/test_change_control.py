# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import re
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from duvora.changecontrol import validate_window, window_open
from duvora.core import Problem, Store
from duvora.server import Application

RELEASE = {"action": "release", "devices": ["bf3-01"]}
OK = "APPLY SIMULATION"


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp()


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Base(unittest.TestCase):
    env = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = patch.dict("os.environ", self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = Store(str(Path(self.tmp.name) / "state.db"), demo=True)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def actions(self):
        return [a["action"] for a in self.store.snapshot()["audit"]]

    def window(self, start, end, devices=("bf3-01",), ident="night"):
        return self.store.put_window("admin", ident, {"devices": list(devices), "start": iso(start), "end": iso(end)})


class WindowTests(Base):
    def test_weekly_window_crosses_midnight(self):
        w = validate_window("w", {"devices": ["bf3-01"], "weekly": {"days": ["fri"], "start": "22:00", "end": "02:00"}})
        # 2027-01-01 is a Friday.
        self.assertFalse(window_open(w, at("2027-01-01T21:59:00")))
        self.assertTrue(window_open(w, at("2027-01-01T23:00:00")))
        self.assertTrue(window_open(w, at("2027-01-02T01:59:00")))
        self.assertFalse(window_open(w, at("2027-01-02T02:00:00")))
        self.assertFalse(window_open(w, at("2027-01-01T01:00:00")))

    def test_invalid_windows(self):
        bad = [{"devices": []}, {"devices": ["bf3-01"]},
               {"devices": ["bf3-01"], "start": "2027-01-01T10:00:00", "end": "2027-01-01T11:00:00Z"},
               {"devices": ["bf3-01"], "start": "2027-01-01T11:00:00Z", "end": "2027-01-01T10:00:00Z"},
               {"devices": ["bf3-01"], "weekly": {"days": ["funday"], "start": "01:00", "end": "02:00"}},
               {"devices": ["bf3-01"], "weekly": {"days": ["mon"], "start": "25:00", "end": "02:00"}}]
        for body in bad:
            with self.assertRaises(Problem, msg=body):
                self.store.put_window("admin", "w", body)

    def test_apply_outside_window_is_refused_audited_and_overridable(self):
        self.window(time.time() + 3600, time.time() + 7200)
        plan = self.store.plan("admin", RELEASE)
        self.assertEqual(plan["windows"], {"bf3-01": {"open": False, "windows": ["night"]}})
        with self.assertRaises(Problem) as exc:
            self.store.apply("admin", plan["id"], OK)
        self.assertEqual(exc.exception.status, 409)
        self.assertIn("plan.apply-refused", self.actions())
        with self.assertRaises(Problem):
            self.store.apply("admin", plan["id"], OK, "short")
        job = self.store.apply("admin", plan["id"], OK, "emergency change INC-42")
        self.assertEqual(job["override"]["reason"], "emergency change INC-42")
        self.assertIn("maintenance.override", self.actions())

    def test_open_window_ended_window_and_unwindowed_devices(self):
        self.window(time.time() - 60, time.time() + 600)
        job = self.store.apply("admin", self.store.plan("admin", RELEASE)["id"], OK)
        self.assertNotIn("override", job)
        self.window(time.time() - 600, time.time() - 60, devices=["bf3-02"], ident="past")
        with self.assertRaises(Problem):
            self.store.apply("admin", self.store.plan("admin", {"action": "release", "devices": ["bf3-02"]})["id"], OK)
        self.store.apply("admin", self.store.plan("admin", {"action": "release", "devices": ["bf3-03"]})["id"], OK)
        self.store.delete_window("admin", "past")
        self.store.apply("admin", self.store.plan("admin", {"action": "release", "devices": ["bf3-02"]})["id"], OK)

    def test_rollback_and_bypass_are_never_held_back(self):
        plan = self.store.plan("admin", {"action": "upgrade", "devices": ["bf3-01"], "firmware": "demo-2.0"})
        job = self.store.apply("admin", plan["id"], OK)
        for _ in range(6):
            self.store.tick()
        self.window(time.time() + 3600, time.time() + 7200)
        self.assertEqual(self.store.rollback("admin", job["id"])["state"], "rolled-back")
        self.store.set_bypass("admin", "bf3-01", True, "BYPASS bf3-01")


class SilenceTests(Base):
    def test_silenced_incident_is_recorded_but_quiet(self):
        self.store.add_silence("admin", {"device": "bf3-03", "hours": 1, "reason": "known bad fan"})
        with patch.object(self.store, "on_incidents_opened") as hook:
            self.store.evaluate_alerts(force=True)
        opened = [i for call in hook.call_args_list for i in call.args[0]]
        self.assertFalse([i for i in opened if i["target"] == "bf3-03"])
        active = [i for i in self.store.incidents("active") if i["target"] == "bf3-03"]
        self.assertTrue(active)
        self.assertEqual(active[0]["silenced"]["reason"], "known bad fan")
        snap = self.store.snapshot()
        self.assertEqual(snap["open_incidents"] + snap["silenced_incidents"], len(self.store.incidents("active")))
        self.assertGreater(snap["silenced_incidents"], 0)
        self.assertIn("silence.created", self.actions())
        later = time.time() + 3601
        with patch("time.time", return_value=later):
            self.assertNotIn("silenced", [i for i in self.store.incidents("active") if i["target"] == "bf3-03"][0])

    def test_silence_validation(self):
        for body in ({"hours": 1, "reason": "everything"}, {"device": "bf3-01", "hours": 0, "reason": "abc"},
                     {"device": "bf3-01", "hours": 10000, "reason": "abc"}, {"device": "bf3-01", "hours": 1, "reason": ""},
                     {"rule": "no-such-rule", "hours": 1, "reason": "abc"}):
            with self.assertRaises(Problem, msg=body):
                self.store.add_silence("admin", body)


class TwoPersonTests(Base):
    env = {"DUVORA_TWO_PERSON": "1"}

    def setUp(self):
        super().setUp()
        self.store.create_user("admin", {"username": "second", "role": "admin", "password": "second-password"})

    def test_needs_a_different_named_admin(self):
        plan = self.store.plan("admin", RELEASE)
        self.assertTrue(plan["approval_required"])
        self.assertGreater(plan["expires"] - time.time(), 600)
        with self.assertRaises(Problem) as exc:
            self.store.apply("admin", plan["id"], OK)
        self.assertIn("different administrator", str(exc.exception))
        for actor, via in (("admin", "session"), ("second", "key")):
            with self.assertRaises(Problem):
                self.store.approve(actor, via, plan["id"])
        self.assertEqual(self.store.approve("second", "session", plan["id"])["approval"]["approver"], "second")
        self.assertEqual(self.store.pending_plans()[0]["approval"]["approver"], "second")
        self.assertEqual(self.store.apply("admin", plan["id"], OK)["approver"], "second")
        self.assertIn("plan.approved", self.actions())
        self.assertIn("plan.apply-refused", self.actions())

    def test_disabled_approver_no_longer_counts(self):
        plan = self.store.plan("admin", RELEASE)
        self.store.approve("second", "token", plan["id"])
        self.store.update_user("admin", "second", {"disabled": True})
        with self.assertRaises(Problem):
            self.store.apply("admin", plan["id"], OK)

    def test_playbook_draft_needs_two_people(self):
        plan = self.store.plan("playbook:intel-match", RELEASE)
        self.store.approve("second", "session", plan["id"])
        with self.assertRaises(Problem):
            self.store.apply("second", plan["id"], OK)
        self.store.apply("admin", plan["id"], OK)


class OffByDefaultTests(Base):
    def test_off_by_default(self):
        plan = self.store.plan("admin", RELEASE)
        self.assertFalse(plan["approval_required"])
        with self.assertRaises(Problem):
            self.store.approve("someone", "session", plan["id"])
        self.store.apply("admin", plan["id"], OK)


class GroupTests(Base):
    def test_group_expands_at_preview_and_never_widens(self):
        self.store.set_labels("admin", "bf3-01", {"labels": {"tier": "edge"}})
        self.store.set_labels("admin", "bf3-03", {"labels": {"tier": "edge"}})
        self.store.put_group("admin", "edge", {"labels": {"tier": "edge"}, "devices": ["bf3-04"]})
        plan = self.store.plan("admin", {"action": "release", "group": "edge"})
        self.assertEqual(plan["spec"]["devices"], ["bf3-01", "bf3-03", "bf3-04"])
        self.assertNotIn("group", plan["spec"])
        self.assertEqual(plan["group"], {"id": "edge", "devices": ["bf3-01", "bf3-03", "bf3-04"]})
        self.store.set_labels("admin", "bf3-02", {"labels": {"tier": "edge"}})
        self.assertEqual(self.store.group("edge")["members"], ["bf3-01", "bf3-02", "bf3-03", "bf3-04"])
        self.assertEqual(self.store.apply("admin", plan["id"], OK)["spec"]["devices"], ["bf3-01", "bf3-03", "bf3-04"])
        self.assertTrue({"group.created", "device.labels-updated"} <= set(self.actions()))

    def test_group_errors(self):
        with self.assertRaises(Problem):
            self.store.put_group("admin", "empty", {})
        self.store.put_group("admin", "none", {"labels": {"tier": "nowhere"}})
        self.store.put_group("admin", "ghost", {"devices": ["bf3-99"]})
        for spec in ({"action": "release", "group": "none"}, {"action": "release", "group": "ghost"},
                     {"action": "release", "group": "missing"}, {"action": "release", "group": "none", "devices": ["bf3-01"]}):
            with self.assertRaises(Problem, msg=spec):
                self.store.plan("admin", spec)
        with self.assertRaises(Problem):
            self.store.set_labels("admin", "bf3-99", {"labels": {"a": "b"}})


class RouteAccessTests(Base):
    """Every mutating route is admin-only, apart from agent ingestion and the caller's own account."""
    SELF_SERVICE = {"/me/password", "/tokens", "/tokens/{id}"}
    # Read-only despite the verb: they evaluate a model or ask a question and change nothing.
    VIEWER_POSTS = {"/steering/evaluate", "/steering/explain", "/copilot"}

    def test_viewers_and_agents_cannot_mutate(self):
        app = Application(self.store, {})
        checked = 0
        for method, regex, access, _ in app.routes:
            if method == "GET" or access == "agent-only":
                continue
            path = regex.pattern[1:-1]
            pattern = re.sub(r"\(\?P<\w+>[^)]*\)", "{id}", path).replace("\\", "")[len("/api/v1"):]
            url = re.sub(r"\(\?P<\w+>[^)]*\)", "x", path).replace("\\", "")
            if pattern in self.SELF_SERVICE or pattern in self.VIEWER_POSTS:
                continue
            for role in ("viewer", "agent"):
                with self.assertRaises(Problem, msg=f"{method} {pattern} as {role}") as exc:
                    app.dispatch(method, url, "nobody", role, {}, {}, "session")
                self.assertEqual(exc.exception.status, 403, f"{method} {pattern} as {role}")
            checked += 1
        self.assertGreater(checked, 30)


if __name__ == "__main__":
    unittest.main()
