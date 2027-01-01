# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import csv
import io
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from duvora.cli import request, verify_file
from duvora.core import Problem, Store
from duvora.server import Application, handler


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "state.db")
        self.store = Store(self.path, demo=True)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def note(self, actor="admin", detail="x"):
        with self.store.transaction():
            self.store.event(actor, "test.event", {"value": detail})

    def sql(self, statement, *args):
        with self.store.transaction():
            self.store.db.execute(statement, args)


class IncidentTests(Base):
    def setUp(self):
        super().setUp()
        self.store.evaluate_alerts(force=True)
        self.ident = next(i["id"] for i in self.store.incidents("active") if i["rule"] == "health-degraded")

    def test_assign_note_and_timeline(self):
        self.store.assign("admin", self.ident, {"assignee": "admin"})
        self.store.incident_action("admin", self.ident, "ack")
        detail = self.store.add_note("admin", self.ident, {"text": "Fan is failing"})
        self.assertEqual(detail["incident"]["assignee"], "admin")
        kinds = [e["kind"] for e in detail["timeline"]]
        self.assertEqual(kinds[0], "opened")
        self.assertTrue({"assigned", "acknowledged", "note"} <= set(kinds))
        # Re-evaluation must keep the assignee.
        self.store.evaluate_alerts(force=True)
        self.assertEqual(self.store.incident(self.ident)["assignee"], "admin")
        self.store.incident_action("admin", self.ident, "resolve")
        self.assertEqual(self.store.incident_detail(self.ident)["timeline"][-1]["kind"], "resolved")
        actions = [a["action"] for a in self.store.snapshot()["audit"]]
        self.assertTrue({"incident.assigned", "incident.note-added"} <= set(actions))
        self.assertIsNone(self.store.assign("admin", self.ident, {"assignee": None})["incident"]["assignee"])

    def test_validation(self):
        for call, body in ((self.store.add_note, {"text": ""}), (self.store.add_note, {"text": "x" * 2001}),
                           (self.store.assign, {"assignee": "nobody"}), (self.store.assign, {})):
            with self.assertRaises(Problem, msg=body):
                call("admin", self.ident, body)
        with self.assertRaises(Problem):
            self.store.add_note("admin", "missing", {"text": "hi"})
        self.store.create_user("admin", {"username": "gone", "role": "viewer", "password": "viewer-password"})
        self.store.update_user("admin", "gone", {"disabled": True})
        with self.assertRaises(Problem):
            self.store.assign("admin", self.ident, {"assignee": "gone"})


class ChainTests(Base):
    def verify(self, expect=None):
        return self.store.audit_verify(expect)

    def test_intact_chain_and_recorded_head(self):
        self.note()
        head = self.verify()["head"]
        self.note()
        result = self.verify(head)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["last_seq"], int(result["head"].split(":")[0]))
        self.assertFalse(self.verify(head.split(":")[0] + ":" + "0" * 64)["ok"])
        with self.assertRaises(Problem):
            self.verify("nonsense")

    def test_edit_delete_and_truncate_are_detected(self):
        for i in range(5):
            self.note(detail=str(i))
        rows = [r[0] for r in self.store.db.execute("SELECT seq FROM audit ORDER BY seq")]
        original = self.store.db.execute("SELECT body FROM audit WHERE seq=?", (rows[-3],)).fetchone()[0]
        self.sql("UPDATE audit SET body=? WHERE seq=?", original.replace("test.event", "test.other"), rows[-3])
        self.assertEqual(self.verify()["problem"]["seq"], rows[-3])
        self.sql("UPDATE audit SET body=? WHERE seq=?", original, rows[-3])
        self.assertTrue(self.verify()["ok"])
        self.sql("DELETE FROM audit WHERE seq=?", rows[-3])
        self.assertEqual(self.verify()["problem"]["seq"], rows[-2])
        self.sql("DELETE FROM audit WHERE seq>?", rows[-4])
        self.assertIn("newest rows", self.verify()["problem"]["reason"])

    def test_row_written_without_a_hash(self):
        self.sql("INSERT INTO audit(body) VALUES(?)", '{"time":1,"actor":"x","action":"y","detail":{}}')
        self.assertIn("without a hash", self.verify()["problem"]["reason"])

    def test_retention_keeps_the_chain_verifiable(self):
        self.note()
        head = self.verify()["head"]
        self.store.housekeeping(time.time() + 91 * 86400)
        self.note()
        result = self.verify(head)
        self.assertTrue(result["ok"], result)
        self.assertIsNotNone(result["pruned_through"])

    def test_offline_verify(self):
        self.note()
        self.assertTrue(verify_file(self.path, None)["ok"])
        backup = Path(self.tmp.name) / "backup.db"
        backup.write_bytes(self.store.backup("admin"))
        self.assertTrue(verify_file(str(backup), None)["ok"])
        with self.assertRaises(ValueError):
            verify_file(str(Path(self.tmp.name) / "none.db"), None)
        self.assertFalse((Path(self.tmp.name) / "none.db").exists())

    def test_upgrade_chains_existing_rows(self):
        old = str(Path(self.tmp.name) / "old.db")
        db = sqlite3.connect(old)
        db.execute("CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)")
        for i in range(3):
            db.execute("INSERT INTO audit(body) VALUES(?)", (json.dumps({"time": time.time(), "actor": "a", "action": "old", "detail": i}),))
        db.commit()
        db.close()
        store = Store(old)
        try:
            result = store.audit_verify()
            self.assertTrue(result["ok"], result)
            self.assertGreaterEqual(result["checked"], 4)
        finally:
            store.close()
        again = Store(old)
        self.assertTrue(again.audit_verify()["ok"])
        again.close()


class SearchTests(Base):
    def test_filters_paging_and_csv(self):
        self.note("=HYPERLINK(1)", "needle-one")
        self.note("bob", "needle-two")
        self.assertEqual(len(self.store.audit_search({"q": "NEEDLE"})["events"]), 2)
        self.assertEqual([e["actor"] for e in self.store.audit_search({"actor": "bob"})["events"]], ["bob"])
        self.assertEqual(self.store.audit_search({"action": "test."})["events"][0]["actor"], "bob")
        self.assertEqual(self.store.audit_search({"action": "test.", "until": "2000-01-01T00:00:00Z"})["events"], [])
        first = self.store.audit_search({"action": "test.", "limit": "1"})
        self.assertEqual(first["next_before"], first["events"][0]["seq"])
        second = self.store.audit_search({"action": "test.", "limit": "1", "before": str(first["next_before"])})
        self.assertIsNone(second["next_before"])
        rows = list(csv.DictReader(io.StringIO(self.store.audit_csv({"q": "needle-one"}))))
        self.assertEqual(rows[0]["actor"], "'=HYPERLINK(1)")
        with self.assertRaises(Problem):
            self.store.audit_search({"since": "yesterday"})

    def test_http_routes(self):
        app = Application(self.store, {"viewer": ("viewer", "v" * 24), "admin": ("admin", "a" * 24)})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(app))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            self.assertTrue(request(url, "v" * 24, "/api/v1/audit/verify")["ok"])
            self.assertIn("events", request(url, "v" * 24, "/api/v1/audit?limit=5"))
            self.assertIn("seq,time", str(request(url, "v" * 24, "/api/v1/audit.csv")))
            self.store.evaluate_alerts(force=True)
            ident = self.store.incidents("active")[0]["id"]
            self.assertEqual(request(url, "a" * 24, f"/api/v1/incidents/{ident}/notes", {"text": "hi"})["timeline"][-1]["kind"], "note")
            self.assertEqual(request(url, "a" * 24, f"/api/v1/incidents/{ident}/assign", {"assignee": "admin"})["incident"]["assignee"], "admin")
            self.assertEqual(request(url, "v" * 24, f"/api/v1/incidents/{ident}")["incident"]["id"], ident)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
