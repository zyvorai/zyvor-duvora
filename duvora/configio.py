# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

"""Configuration as JSON for GitOps: alert rules, steering rule sets, playbooks, groups and windows.

Import is two steps: a dry-run diff, then an import that carries the diff's digest, so what is
written is what was reviewed. Import creates and updates; it never deletes, and it applies nothing
to a device. Sections missing from the file are left alone."""
import hashlib
import json
import time

from .changecontrol import validate_window
from .common import Problem, canonical
from .groups import validate_group
from .playbooks import validate_playbook
from .steering import validate_ruleset

API_VERSION = "duvora/v1"
MAX_ITEMS = 500
SECTIONS = {"alert_rules": "alert_rules", "steering_sets": "steering_sets", "playbooks": "playbooks",
            "groups": "device_groups", "windows": "maintenance_windows"}


def portable(section, body):
    """The fields of a stored object that belong in a configuration file."""
    if section == "alert_rules":
        return {k: body[k] for k in ("id", "enabled", "severity", "threshold") if k in body}
    if section == "steering_sets":
        return {k: body[k] for k in ("id", "description", "default", "rules")}
    return body


class ConfigMixin:
    def _stored(self, section):
        rows = self.db.execute(f"SELECT id, body FROM {SECTIONS[section]} ORDER BY id").fetchall()
        return {r["id"]: json.loads(r["body"]) for r in rows}

    def export_config(self):
        with self.lock:
            out = {"apiVersion": API_VERSION, "kind": "Config"}
            for section in SECTIONS:
                out[section] = [portable(section, body) for body in self._stored(section).values()
                                # Rule sets a playbook drafted are working state, not configuration.
                                if not str(body.get("updated_by", "")).startswith("playbook:")]
        return out

    def _validate_item(self, section, item, stored):
        """(id, the body to store) for one entry of an imported file."""
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise Problem(f"Every entry in {section} needs an id")
        ident = item["id"]
        body = {k: v for k, v in item.items() if k != "id"}
        if section == "alert_rules":
            if ident not in stored:
                raise Problem(f"Unknown alert rule {ident}; rules are built in")
            return ident, self.changed_rule(dict(stored[ident]), body) if body else stored[ident]
        validator = {"steering_sets": validate_ruleset, "playbooks": validate_playbook,
                     "groups": validate_group, "windows": validate_window}[section]
        return ident, validator(ident, body)

    def _plan_config(self, config):
        """Validate a file and compare it with what is stored. Caller holds the lock."""
        if not isinstance(config, dict) or config.get("apiVersion") != API_VERSION or config.get("kind") != "Config":
            raise Problem(f'A configuration file has apiVersion "{API_VERSION}" and kind "Config"')
        unknown = set(config) - set(SECTIONS) - {"apiVersion", "kind"}
        if unknown:
            raise Problem("Unknown sections: " + ", ".join(sorted(unknown)))
        changes, writes = {}, []
        for section in SECTIONS:
            if section not in config:
                continue
            items = config[section]
            if not isinstance(items, list) or len(items) > MAX_ITEMS:
                raise Problem(f"{section} must be a list of at most {MAX_ITEMS} entries")
            stored = self._stored(section)
            seen, created, updated, unchanged = set(), [], [], 0
            for item in items:
                ident, body = self._validate_item(section, item, stored)
                if ident in seen:
                    raise Problem(f"{section} lists {ident} twice")
                seen.add(ident)
                after = portable(section, body)
                if ident not in stored:
                    created.append({"id": ident, "after": after})
                elif canonical(portable(section, stored[ident])) != canonical(after):
                    updated.append({"id": ident, "before": portable(section, stored[ident]), "after": after})
                else:
                    unchanged += 1
                    continue
                writes.append((section, ident, body))
            changes[section] = {"create": created, "update": updated, "unchanged": unchanged,
                                # Playbook drafts are working state: never exported, so not a difference either.
                                "only_here": sorted(i for i in set(stored) - seen
                                                    if not str(stored[i].get("updated_by", "")).startswith("playbook:"))}
        digest = hashlib.sha256(canonical(changes).encode()).hexdigest()
        return changes, writes, digest

    def diff_config(self, body):
        if not isinstance(body, dict) or set(body) != {"config"}:
            raise Problem("Provide config")
        with self.lock:
            changes, writes, digest = self._plan_config(body["config"])
        return {"changes": changes, "writes": len(writes), "digest": digest}

    def import_config(self, actor, body):
        if not isinstance(body, dict) or set(body) != {"config", "digest"}:
            raise Problem("Provide config and the digest from the dry-run diff")
        with self.transaction():
            changes, writes, digest = self._plan_config(body["config"])
            if body["digest"] != digest:
                raise Problem("The configuration or the server changed since the diff; run the diff again", 409)
            for section, ident, item in writes:
                if section == "steering_sets":
                    item = {**item, "updated": time.time(), "updated_by": actor}
                self.db.execute(f"INSERT INTO {SECTIONS[section]}(id,body) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                                (ident, canonical(item)))
            if writes:
                self.event(actor, "config.imported", {"digest": digest, "changes": {
                    s: {k: [x["id"] for x in c[k]] for k in ("create", "update")} for s, c in changes.items() if c["create"] or c["update"]}})
        return {"imported": len(writes), "digest": digest, "changes": changes}
