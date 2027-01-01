# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Device labels and saved groups. A group is a convenience for choosing targets: it is expanded to
explicit device ids when a plan is previewed, and the plan keeps exactly those ids. Later label or
group changes never widen an existing plan."""
import json

from .changecontrol import device_list
from .common import Problem, canonical, name

SCHEMA = """
CREATE TABLE IF NOT EXISTS device_labels(device TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_groups(id TEXT PRIMARY KEY, body TEXT NOT NULL);
"""
MAX_LABELS = 20


def validate_labels(value):
    if not isinstance(value, dict) or len(value) > MAX_LABELS:
        raise Problem(f"labels must be an object with at most {MAX_LABELS} entries")
    for key, item in value.items():
        name(key, "label name")
        name(item, f"label {key}")
    return dict(value)


def validate_group(ident, body):
    name(ident, "group id")
    if not isinstance(body, dict) or set(body) - {"description", "devices", "labels"}:
        raise Problem("A group has description, devices and labels")
    description = body.get("description", "")
    if not isinstance(description, str) or len(description) > 200:
        raise Problem("description must be at most 200 characters")
    devices = device_list(body.get("devices", []), required=False)
    labels = validate_labels(body.get("labels", {}))
    if not devices and not labels:
        raise Problem("A group needs devices, labels or both")
    return {"id": ident, "description": description, "devices": devices, "labels": labels}


class GroupsMixin:
    def init_groups(self):
        self.db.executescript(SCHEMA)

    def device_labels(self):
        with self.lock:
            return {r["device"]: json.loads(r["body"]) for r in self.db.execute("SELECT device, body FROM device_labels")}

    def set_labels(self, actor, device_id, body):
        if not isinstance(body, dict) or set(body) != {"labels"}:
            raise Problem("Provide labels")
        labels = validate_labels(body["labels"])
        with self.transaction():
            self.device(device_id)
            if labels:
                self.db.execute("INSERT INTO device_labels VALUES(?,?) ON CONFLICT(device) DO UPDATE SET body=excluded.body",
                                (device_id, canonical(labels)))
            else:
                self.db.execute("DELETE FROM device_labels WHERE device=?", (device_id,))
            self.event(actor, "device.labels-updated", {"id": device_id, "labels": labels})
        return {"id": device_id, "labels": labels}

    def group_members(self, group):
        """The explicit device ids a group stands for right now: listed devices plus label matches."""
        members = set(group["devices"])
        if group["labels"]:
            known = {d["id"] for d in self.rows("devices")}
            members |= {ident for ident, labels in self.device_labels().items()
                        if ident in known and all(labels.get(k) == v for k, v in group["labels"].items())}
        return sorted(members)

    def groups(self):
        with self.lock:
            found = [json.loads(r[0]) for r in self.db.execute("SELECT body FROM device_groups ORDER BY id")]
            return [{**g, "members": self.group_members(g)} for g in found]

    def group(self, ident):
        with self.lock:
            row = self.db.execute("SELECT body FROM device_groups WHERE id=?", (ident,)).fetchone()
            if not row:
                raise Problem("Group not found", 404)
            g = json.loads(row[0])
            return {**g, "members": self.group_members(g)}

    def put_group(self, actor, ident, body):
        g = validate_group(ident, body)
        with self.transaction():
            existed = self.db.execute("SELECT 1 FROM device_groups WHERE id=?", (ident,)).fetchone()
            self.db.execute("INSERT INTO device_groups VALUES(?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body", (ident, canonical(g)))
            self.event(actor, "group.updated" if existed else "group.created", g)
        return {**g, "members": self.group_members(g)}

    def delete_group(self, actor, ident):
        with self.transaction():
            if not self.db.execute("DELETE FROM device_groups WHERE id=?", (ident,)).rowcount:
                raise Problem("Group not found", 404)
            self.event(actor, "group.deleted", {"id": ident})
        return {"deleted": ident}

    def expand_target(self, spec):
        """Replace `group` in a plan spec with the explicit ids it stands for at preview time."""
        if not isinstance(spec, dict) or "group" not in spec:
            return spec, None
        if "devices" in spec:
            raise Problem("Give devices or group, not both")
        group = self.group(name(spec["group"], "group id"))
        if not group["members"]:
            raise Problem(f"Group {group['id']} matches no devices", 409)
        if len(group["members"]) > 100:
            raise Problem(f"Group {group['id']} matches {len(group['members'])} devices; a plan targets at most 100", 409)
        expanded = {k: v for k, v in spec.items() if k != "group"}
        expanded["devices"] = group["members"]
        return expanded, {"id": group["id"], "devices": group["members"]}
