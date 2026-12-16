"""Say what the inventory snapshot shows about the policy or resource an alert's events changed.

A role-assignment alert already notes a target that was privileged in the snapshot
(``annotate_alerts`` in ingest/inventory.py). This module does the same for Conditional
Access policies and Azure resources. It reads only the events a rule matched (the alert's
evidence ids), so volume and sequence analytics, which store none, are left as they are.

The snapshot is the state at the time it was exported, which may be before or after the
alert. Each note gives the snapshot's date so the reader can tell.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from tracewright.store import CaseStore

_GUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_RESOURCE_ID = re.compile(r"/subscriptions/[^\s;,\"'<>]+", re.IGNORECASE)
# Policy names this short are too likely to appear inside other text to match by name.
_MIN_NAME = 4
_NOTES_PER_KIND = 2
_EVENT_BATCH = 2000
_STATES = {
    "enabled": "enabled",
    "disabled": "disabled",
    "enabledforreportingbutnotenforced": "report-only",
}


def annotate_targets(store: CaseStore, alerts: list[Any]) -> None:
    """Append snapshot facts about changed Conditional Access policies and Azure resources."""
    policies = _policies(store)
    resources = _resources(store)
    if not policies and not resources:
        return
    wanted = {event_id for alert in alerts for event_id in (getattr(alert, "evidence_ids", None) or [])}
    if not wanted:
        return
    events = _events(store, wanted)
    privileged = _privileged_ids(store) if resources else set()
    for alert in alerts:
        rows = [events[event_id] for event_id in (getattr(alert, "evidence_ids", None) or []) if event_id in events]
        if not rows:
            continue
        notes = _policy_notes(rows, policies) + _resource_notes(rows, resources, privileged)
        description = str(getattr(alert, "description", ""))
        added = [note for note in notes if note not in description]
        if added:
            alert.description = (description + " " + " ".join(added)).strip()


def _policies(store: CaseStore) -> list[dict[str, Any]]:
    rows = store.execute(
        """
        SELECT object_id, display_name, state, include_users, exclude_users, exclude_groups,
            exclude_roles, grant_operator, grant_controls, snapshot_time
        FROM inventory_ca_policies
        """
    ).fetchall()
    keys = (
        "object_id",
        "display_name",
        "state",
        "include_users",
        "exclude_users",
        "exclude_groups",
        "exclude_roles",
        "grant_operator",
        "grant_controls",
        "snapshot_time",
    )
    return [dict(zip(keys, row, strict=True)) for row in rows]


def _resources(store: CaseStore) -> dict[str, dict[str, Any]]:
    rows = store.execute(
        """
        SELECT object_id, name, resource_type, resource_group, identity_type, identity_principal_ids, snapshot_time
        FROM inventory_resources
        """
    ).fetchall()
    keys = ("object_id", "name", "resource_type", "resource_group", "identity_type", "principal_ids", "snapshot_time")
    return {str(row[0]).lower(): dict(zip(keys, row, strict=True)) for row in rows if row[0]}


def _privileged_ids(store: CaseStore) -> set[str]:
    rows = store.execute("SELECT object_id FROM inventory_principals WHERE privileged").fetchall()
    return {str(row[0]).lower() for row in rows if row[0]}


def _events(store: CaseStore, wanted: set[str]) -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    ids = sorted(wanted)
    for start in range(0, len(ids), _EVENT_BATCH):
        batch = ids[start : start + _EVENT_BATCH]
        marks = ", ".join("?" for _ in batch)
        rows = store.execute(
            f"""
            SELECT event_id, event_action, target_resource, target_user_name, extra
            FROM events WHERE event_id IN ({marks})
            """,
            batch,
        ).fetchall()
        for event_id, action, resource, target_user, extra in rows:
            found[str(event_id)] = {
                "action": str(action or ""),
                "resource": str(resource or ""),
                "target_user": str(target_user or ""),
                "targets": _extra_text(extra),
            }
    return found


def _extra_text(extra: object) -> str:
    """The extra fields that name a target: TargetResources, TargetType, ObjectId and ResourceId."""
    if not extra:
        return ""
    try:
        parsed = json.loads(str(extra))
    except json.JSONDecodeError:
        return ""
    if not isinstance(parsed, dict):
        return ""
    keep = []
    for key in ("TargetResources", "TargetType", "ObjectId", "ResourceId", "_ResourceId"):
        value = parsed.get(key)
        if isinstance(value, str):
            keep.append(value)
    return " ; ".join(keep)


def _policy_notes(rows: Iterable[dict[str, str]], policies: list[dict[str, Any]]) -> list[str]:
    if not policies:
        return []
    by_id = {str(policy["object_id"]).lower(): policy for policy in policies if policy["object_id"]}
    matched: dict[str, dict[str, Any]] = {}
    for row in rows:
        text = " ; ".join((row["resource"], row["target_user"], row["targets"]))
        for guid in _GUID.findall(text):
            policy = by_id.get(guid.lower())
            if policy is not None:
                matched.setdefault(str(policy["object_id"]).lower(), policy)
        # A name is only trusted on an event about a policy, so a user or group that shares
        # a policy's name does not pick it up.
        about_policy = "conditional access" in row["action"].lower() or "policy" in row["targets"].lower()
        if not about_policy:
            continue
        lowered = text.lower()
        for policy in policies:
            name = str(policy["display_name"] or "").strip()
            if len(name) >= _MIN_NAME and name.lower() in lowered:
                matched.setdefault(str(policy["object_id"]).lower(), policy)
    return _limited([_describe_policy(policy) for policy in matched.values()], "Conditional Access policies")


def _resource_notes(
    rows: Iterable[dict[str, str]], resources: dict[str, dict[str, Any]], privileged: set[str]
) -> list[str]:
    if not resources:
        return []
    matched: dict[str, dict[str, Any]] = {}
    for row in rows:
        for found in _RESOURCE_ID.findall(" ; ".join((row["resource"], row["targets"]))):
            resource = _closest_resource(found, resources)
            if resource is not None:
                matched.setdefault(str(resource["object_id"]).lower(), resource)
    return _limited([_describe_resource(item, privileged) for item in matched.values()], "Azure resources")


def _closest_resource(resource_id: str, resources: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """The inventory resource that is this id or the nearest resource above it.

    A role assignment or an extension has its own id under the resource it belongs to, so
    the id is cut back one segment at a time. Subscriptions and resource groups are not
    matched: every resource sits under one, so naming it says nothing about the change.
    """
    parts = resource_id.rstrip("/").lower().split("/")
    while len(parts) > 1:
        candidate = "/".join(parts)
        if "/providers/" in candidate:
            found = resources.get(candidate)
            if found is not None:
                return found
        parts.pop()
    return None


def _limited(notes: list[str], plural: str) -> list[str]:
    notes = sorted(notes)
    if len(notes) <= _NOTES_PER_KIND:
        return notes
    extra = len(notes) - _NOTES_PER_KIND
    return [*notes[:_NOTES_PER_KIND], f"{extra} more {plural} from the snapshot match this alert."]


def _date(value: object) -> str:
    return value.date().isoformat() if isinstance(value, datetime) else "unknown date"


def _list(value: object) -> list[str]:
    if not value:
        return []
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return []
    return [str(item) for item in parsed] if isinstance(parsed, list) else []


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def _describe_policy(policy: dict[str, Any]) -> str:
    state_raw = str(policy["state"] or "").strip()
    state = _STATES.get(state_raw.lower(), state_raw or "state not recorded")
    parts = [state]
    controls = _list(policy["grant_controls"])
    if controls:
        joiner = " or " if str(policy["grant_operator"] or "").upper() == "OR" else " and "
        parts.append("grant requires " + joiner.join(controls))
    included = _list(policy["include_users"])
    if any(item.lower() == "all" for item in included):
        parts.append("applies to all users")
    excluded = [
        _count(len(_list(policy[key])), noun)
        for key, noun in (("exclude_users", "user"), ("exclude_groups", "group"), ("exclude_roles", "role"))
        if _list(policy[key])
    ]
    if excluded:
        parts.append("excludes " + ", ".join(excluded))
    name = str(policy["display_name"] or policy["object_id"])
    return f'Conditional Access policy "{name}" in the inventory snapshot of {_date(policy["snapshot_time"])}: ' + (
        "; ".join(parts) + "."
    )


def _describe_resource(resource: dict[str, Any], privileged: set[str]) -> str:
    name = str(resource["name"] or resource["object_id"])
    kind = str(resource["resource_type"] or "type not recorded")
    where = f" in resource group {resource['resource_group']}" if resource["resource_group"] else ""
    identity = str(resource["identity_type"] or "").strip()
    principals = {item.lower() for item in _list(resource["principal_ids"])}
    if not identity or identity.lower() == "none":
        held = "no managed identity"
    elif principals & privileged:
        held = f"managed identity ({identity}) that is privileged in the snapshot"
    else:
        held = f"managed identity ({identity})"
    when = _date(resource["snapshot_time"])
    return f'Azure resource "{name}" ({kind}){where} in the inventory snapshot of {when}: {held}.'
