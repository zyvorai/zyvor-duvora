# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Audit search, CSV export and a tamper-evident hash chain.

Each row stores sha256(previous hash, sequence, body). Editing, deleting or reordering a row breaks
the chain from that point. Retention removes the oldest rows and keeps the last removed hash as the
anchor. This is evidence of tampering, not prevention: someone who can write the database can rebuild
the whole chain, so record the head hash (`duvoractl audit-verify`) somewhere they cannot reach, or
export events to a SIEM, and check it later with --expect."""
import csv
import hashlib
import io
import json
from datetime import datetime, timezone

from .common import Problem, canonical

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_chain(key TEXT PRIMARY KEY, seq INTEGER NOT NULL, hash TEXT NOT NULL);
"""
CSV_LIMIT = 100000
PAGE_LIMIT = 1000


def link(previous, seq, body):
    return hashlib.sha256(f"{previous}\n{seq}\n{body}".encode()).hexdigest()


def mark(db, key):
    row = db.execute("SELECT seq, hash FROM audit_chain WHERE key=?", (key,)).fetchone()
    return (row[0], row[1]) if row else None


def set_mark(db, key, seq, digest):
    db.execute("INSERT INTO audit_chain VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET seq=excluded.seq, hash=excluded.hash",
               (key, seq, digest))


def migrate(db):
    """Add the chain to an existing database. Rows written before this release are chained as they
    are now, so tampering that happened earlier cannot be detected."""
    db.executescript(SCHEMA)
    if "hash" in {r[1] for r in db.execute("PRAGMA table_info(audit)")}:
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("ALTER TABLE audit ADD COLUMN hash TEXT")
        previous, last = "", 0
        for seq, body in db.execute("SELECT seq, body FROM audit ORDER BY seq").fetchall():
            previous, last = link(previous, seq, body), seq
            db.execute("UPDATE audit SET hash=? WHERE seq=?", (previous, seq))
        if last:
            set_mark(db, "head", last, previous)
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise


def verify(db, expect=None):
    """Walk the chain of a sqlite3 connection. `expect` is an earlier head as "seq:hash"."""
    anchor, head = mark(db, "anchor"), mark(db, "head")
    wanted = None
    if expect:
        seq, _, digest = str(expect).partition(":")
        if not seq.isdigit() or len(digest) != 64:
            raise Problem("expect is written seq:hash")
        wanted = (int(seq), digest)
    last, previous = anchor or (0, "")
    checked, first, problem, seen = 0, None, None, None
    for seq, body, digest in db.execute("SELECT seq, body, hash FROM audit ORDER BY seq"):
        if digest is None:
            problem = {"seq": seq, "reason": "row was written without a hash"}
        elif seq <= last:
            problem = {"seq": seq, "reason": "row is older than the retention anchor"}
        elif digest != link(previous, seq, body):
            problem = {"seq": seq, "reason": "hash does not match: this row or the one before it was changed or removed"}
        if problem:
            break
        previous, last, checked = digest, seq, checked + 1
        first = first or seq
        if wanted and seq == wanted[0]:
            seen = digest
    if not problem and (head or (0, "")) != (last, previous):
        problem = {"seq": (head or (last, ""))[0], "reason": "the newest rows were removed or changed"}
    if not problem and wanted:
        if seen is None and anchor and wanted[0] <= anchor[0]:
            seen = anchor[1] if wanted[0] == anchor[0] else wanted[1]
        if seen != wanted[1]:
            problem = {"seq": wanted[0], "reason": "the recorded head is no longer in the chain"}
    return {"ok": problem is None, "checked": checked, "first_seq": first, "last_seq": last if checked else None,
            "head": f"{last}:{previous}" if previous else None, "pruned_through": anchor[0] if anchor else None, "problem": problem}


def parse_when(value, field):
    try:
        return float(value)
    except ValueError:
        pass
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise Problem(f"{field} must be epoch seconds or an ISO-8601 time") from None
    return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).timestamp()


def safe_cell(value):
    """Stop spreadsheet programs from running a cell as a formula (actor names come from sign-in attempts)."""
    return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


class AuditMixin:
    def init_audit(self):
        migrate(self.db)

    def append_audit(self, row):
        """Insert one event and extend the chain; returns (seq, hash). Caller holds the transaction."""
        body = canonical(row)
        previous = (mark(self.db, "head") or mark(self.db, "anchor") or (0, ""))[1]
        seq = self.db.execute("INSERT INTO audit(body) VALUES(?)", (body,)).lastrowid
        digest = link(previous, seq, body)
        self.db.execute("UPDATE audit SET hash=? WHERE seq=?", (digest, seq))
        set_mark(self.db, "head", seq, digest)
        return seq, digest

    def prune_audit(self, cutoff):
        """Remove the oldest rows up to the first one inside retention, never from the middle. Caller holds the transaction."""
        keep = self.db.execute("SELECT min(seq) FROM audit WHERE json_extract(body,'$.time')>=?", (cutoff,)).fetchone()[0]
        row = self.db.execute("SELECT seq, hash FROM audit WHERE seq<? ORDER BY seq DESC LIMIT 1",
                              (keep if keep is not None else 2**62,)).fetchone()
        if not row:
            return 0
        if row["hash"]:
            set_mark(self.db, "anchor", row["seq"], row["hash"])
        return self.db.execute("DELETE FROM audit WHERE seq<=?", (row["seq"],)).rowcount

    def _audit_query(self, query, limit):
        query = query or {}
        where, args = [], []
        if query.get("q"):
            where.append("instr(lower(body), lower(?))>0")
            args.append(str(query["q"])[:200])
        if query.get("actor"):
            where.append("json_extract(body,'$.actor')=?")
            args.append(query["actor"])
        if query.get("action"):
            # "plan." matches every plan action; a full name matches itself.
            where.append("substr(json_extract(body,'$.action'),1,?)=?")
            args += [len(query["action"]), query["action"]]
        for key, op in (("since", ">="), ("until", "<=")):
            if query.get(key):
                where.append(f"json_extract(body,'$.time'){op}?")
                args.append(parse_when(query[key], key))
        if query.get("before"):
            where.append("seq<?")
            args.append(int(query["before"]))
        sql = "SELECT seq, body, hash FROM audit" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY seq DESC LIMIT ?"
        with self.lock:
            return self.db.execute(sql, args + [limit]).fetchall()

    def audit_search(self, query=None):
        limit = max(1, min(PAGE_LIMIT, int((query or {}).get("limit") or 200)))
        rows = self._audit_query(query, limit + 1)
        events = [{"seq": r["seq"], "hash": r["hash"], **json.loads(r["body"])} for r in rows[:limit]]
        return {"events": events, "next_before": events[-1]["seq"] if len(rows) > limit else None}

    def audit_csv(self, query=None):
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["seq", "time", "actor", "action", "detail", "hash"])
        for r in self._audit_query(query, CSV_LIMIT):
            e = json.loads(r["body"])
            writer.writerow([r["seq"], datetime.fromtimestamp(e["time"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                             safe_cell(str(e["actor"])), safe_cell(e["action"]), safe_cell(canonical(e["detail"])), r["hash"] or ""])
        return out.getvalue()

    def audit_verify(self, expect=None):
        with self.lock:
            return verify(self.db, expect)
