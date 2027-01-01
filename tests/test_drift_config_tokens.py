# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import copy
import json
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from duvora.cli import request
from duvora.core import Problem, Store
from duvora.server import Application, handler


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(str(Path(self.tmp.name) / "state.db"), demo=True)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def actions(self):
        return [a["action"] for a in self.store.snapshot()["audit"]]


class DriftTests(Base):
    def report(self, **summary):
        d = {"id": "node-1", "source": "duvora-ebpf", "policy_ids": [], "services": [], **summary}
        return d

    def test_simulated_devices_are_never_reported_in_sync(self):
        report = self.store.drift()
        self.assertEqual(report["summary"]["in-sync"], 0)
        steered = next(d for d in report["devices"] if d["id"] == "bf3-01")
        self.assertEqual((steered["status"], steered["steering"]["status"], steered["steering"]["observed"]), ("simulated", "simulated", None))
        self.assertEqual(next(d for d in report["devices"] if d["id"] == "bf3-04")["status"], "none")

    def test_isolation_states(self):
        now = time.time()
        wanted = {"stage": "shadow", "policy_id": "p1", "revision": 3}
        seen = {"mode": "shadow", "policy_id": "p1", "revision": 3, "applied_revision": 3}
        def status(ni, isolation, updated=now, **ebpf):
            e = {"updated": updated, "isolation": isolation, **ebpf}
            return self.store.isolation_drift(self.report(netra_isolation=ni, ebpf=e), now)["status"]
        self.assertEqual(status(wanted, seen), "in-sync")
        self.assertEqual(status(wanted, {**seen, "applied_revision": 2}), "drift")
        self.assertEqual(status({**wanted, "stage": "enforce"}, seen), "drift")
        self.assertEqual(status(wanted, None), "drift")
        self.assertEqual(status(None, seen), "drift")
        self.assertEqual(status(wanted, seen, updated=now - 3600), "unknown")
        self.assertEqual(status(wanted, seen, stale=True), "unknown")
        self.assertEqual(status(None, None), "none")
        self.assertEqual(self.store.isolation_drift(self.report(netra_isolation=wanted), now)["status"], "unknown")

    def test_steering_states(self):
        now = time.time()
        wanted = {"ruleset": "r", "stage": "shadow", "digest": "d", "revision": 2, "bypass": {"engaged": False}}
        seen = {"ruleset": "r", "effective_mode": "shadow", "applied_revision": 2, "bypass": False, "attached": True, "updated": now}
        def result(s, status):
            return self.store.steering_drift(self.report(steering=s, steering_status=status), now, {"r": "d"})
        self.assertEqual(result(wanted, seen)["status"], "in-sync")
        for change in ({"effective_mode": "off"}, {"bypass": True}, {"attached": False}, {"applied_revision": 1}, {"ruleset": "z"}):
            self.assertEqual(result(wanted, {**seen, **change})["status"], "drift", change)
        self.assertEqual(result(wanted, None)["status"], "unknown")
        self.assertEqual(result(wanted, {**seen, "updated": now - 3600})["status"], "unknown")
        self.assertEqual(result(None, seen)["status"], "drift")
        self.assertIn("changed", self.store.steering_drift(self.report(steering=wanted, steering_status=seen), now, {"r": "new"})["detail"])

    def test_services_on_hardware_are_unknown(self):
        d = self.report(services=[{"name": "fw", "image": "x@sha256:" + "a" * 64}])
        self.assertEqual(self.store.service_drift(d)["status"], "unknown")


class ConfigTests(Base):
    def test_export_is_unchanged_against_itself(self):
        config = json.loads(json.dumps(self.store.export_config()))
        diff = self.store.diff_config({"config": config})
        self.assertEqual(diff["writes"], 0, diff)
        self.assertTrue(config["steering_sets"] and config["alert_rules"] and config["playbooks"])

    def test_playbook_drafts_are_not_a_difference(self):
        self.store.put_steering_set("playbook:intel-match", "pb-draft", {"default": "bypass", "rules": []})
        config = self.store.export_config()
        self.assertNotIn("pb-draft", [s["id"] for s in config["steering_sets"]])
        self.assertEqual(self.store.diff_config({"config": config})["changes"]["steering_sets"]["only_here"], [])

    def test_diff_writes_nothing_and_import_needs_its_digest(self):
        config = self.store.export_config()
        rule = next(r for r in config["alert_rules"] if r["id"] == "temperature-high")
        rule["threshold"] = 70
        config["groups"] = [{"id": "edge", "description": "", "devices": ["bf3-01"], "labels": {}}]
        config["windows"] = [{"id": "w", "devices": ["bf3-01"], "weekly": {"days": ["sat"], "start": "01:00", "end": "02:00"}}]
        before = self.actions()
        diff = self.store.diff_config({"config": config})
        self.assertEqual(diff["writes"], 3)
        self.assertEqual(diff["changes"]["alert_rules"]["update"][0]["before"]["threshold"], 80)
        self.assertEqual(self.store.groups(), [])
        self.assertEqual(self.actions(), before)
        with self.assertRaises(Problem) as exc:
            self.store.import_config("admin", {"config": config, "digest": "0" * 64})
        self.assertEqual(exc.exception.status, 409)
        self.assertEqual(self.store.import_config("admin", {"config": config, "digest": diff["digest"]})["imported"], 3)
        self.assertEqual(self.store.groups()[0]["id"], "edge")
        self.assertIn("config.imported", self.actions())
        self.assertEqual(self.store.diff_config({"config": config})["writes"], 0)

    def test_import_never_deletes_and_applies_nothing(self):
        self.store.put_group("admin", "keep", {"devices": ["bf3-01"]})
        devices = self.store.rows("devices")
        config = self.store.export_config()
        config["groups"] = []
        config["steering_sets"][0]["default"] = "drop"
        diff = self.store.diff_config({"config": config})
        self.assertEqual(diff["changes"]["groups"]["only_here"], ["keep"])
        self.store.import_config("admin", {"config": config, "digest": diff["digest"]})
        self.assertEqual(self.store.group("keep")["id"], "keep")
        self.assertEqual(self.store.rows("devices"), devices)
        self.assertEqual(self.store.rows("jobs"), [])

    def test_one_bad_entry_rejects_the_whole_file(self):
        config = self.store.export_config()
        config["groups"] = [{"id": "ok", "devices": ["bf3-01"]}, {"id": "bad"}]
        with self.assertRaises(Problem):
            self.store.diff_config({"config": config})
        for bad in ({"apiVersion": "duvora/v2", "kind": "Config"}, {**self.store.export_config(), "users": []},
                    {"apiVersion": "duvora/v1", "kind": "Config", "alert_rules": [{"id": "made-up"}]},
                    {"apiVersion": "duvora/v1", "kind": "Config", "windows": [{}]}):
            with self.assertRaises(Problem, msg=bad):
                self.store.diff_config({"config": bad})
        self.assertEqual(self.store.groups(), [])


class TokenTests(Base):
    def test_expiry(self):
        token = self.store.create_token("admin", {"name": "short", "ttl_days": 1})
        forever = self.store.create_token("admin", {"name": "forever"})
        self.assertIsNone(forever["expires"])
        self.assertEqual(self.store.token_user(token["token"])["username"], "admin")
        later = time.time() + 2 * 86400
        with patch("time.time", return_value=later):
            self.assertIsNone(self.store.token_user(token["token"]))
            self.assertTrue(self.store.token_user(forever["token"]))
            self.assertEqual([t["expired"] for t in self.store.tokens("admin")], [True, False])
            self.store.housekeeping(later)
            self.assertEqual(len(self.store.tokens("admin")), 2)
            self.store.housekeeping(later + 31 * 86400)
        self.assertEqual([t["name"] for t in self.store.tokens("admin")], ["forever"])
        for days in (0, -1, 366, 1.5, True, "7"):
            with self.assertRaises(Problem, msg=days):
                self.store.create_token("admin", {"name": "x", "ttl_days": days})

    def test_server_cap_is_the_default_and_the_limit(self):
        with patch.dict("os.environ", {"DUVORA_TOKEN_MAX_DAYS": "7"}):
            store = Store(str(Path(self.tmp.name) / "capped.db"))
        try:
            self.assertAlmostEqual(store.create_token("admin", {"name": "a"})["expires"], time.time() + 7 * 86400, delta=60)
            for body in ({"name": "b", "ttl_days": 8}, {"name": "b", "ttl_days": 0}):
                with self.assertRaises(Problem):
                    store.create_token("admin", body)
            self.assertIsNotNone(store.create_token("admin", {"name": "c"})["expires"])
        finally:
            store.close()
        with patch.dict("os.environ", {"DUVORA_TOKEN_MAX_DAYS": "soon"}), self.assertRaises(ValueError):
            Store(str(Path(self.tmp.name) / "bad.db"))

    def test_null_ttl_cannot_escape_the_cap(self):
        self.store.token_days = 7
        token = self.store.create_token("admin", {"name": "x", "ttl_days": None})
        self.assertAlmostEqual(token["expires"], time.time() + 7 * 86400, delta=60)


class UpgradeTests(unittest.TestCase):
    def test_old_token_table_gains_expiry_and_old_tokens_keep_working(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "old.db")
            store = Store(path)
            raw = store.create_token("admin", {"name": "old"})["token"]
            store.db.execute("ALTER TABLE api_tokens DROP COLUMN expires")
            store.close()
            store = Store(path)
            try:
                self.assertEqual(store.token_user(raw)["username"], "admin")
                self.assertIsNone(store.tokens("admin")[0]["expires"])
            finally:
                store.close()


class HTTPTests(Base):
    def test_config_over_http_with_a_large_body(self):
        app = Application(self.store, {"admin": ("admin", "a" * 24), "viewer": ("viewer", "v" * 24)})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(app))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            config = request(url, "a" * 24, "/api/v1/config/export")
            big = copy.deepcopy(config)
            big["steering_sets"].append({"id": "big", "description": "", "default": "bypass",
                                         "rules": [{"priority": i, "name": f"r{i}", "action": "allow", "dport": 443, "note": "x" * 80}
                                                   for i in range(1, 801)]})
            self.assertGreater(len(json.dumps(big)), 65536)
            self.assertEqual(request(url, "a" * 24, "/api/v1/config/diff", {"config": big})["writes"], 1)
            self.assertIn("summary", request(url, "v" * 24, "/api/v1/drift"))
            for path in ("/api/v1/config/export", "/api/v1/config/diff"):
                with self.assertRaises(urllib.error.HTTPError) as exc:
                    request(url, "v" * 24, path, {"config": config} if path.endswith("diff") else None)
                self.assertEqual(exc.exception.code, 403)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
