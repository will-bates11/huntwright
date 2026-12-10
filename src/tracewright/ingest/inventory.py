"""Load directory snapshots into inventory tables. These rows are not events."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tracewright.ingest.read import ReadError, iter_records
from tracewright.redact import redact_text
from tracewright.store import CaseStore

_PRIVILEGED_ROLES = (
    "global administrator",
    "privileged role administrator",
    "privileged authentication administrator",
    "exchange administrator",
    "sharepoint administrator",
    "application administrator",
    "cloud application administrator",
)
_EXACT_PRIVILEGED = {"owner", "user access administrator"}
_MEMBER_CAP = 200


def load_inventory_files(store: CaseStore, paths: list[Path]) -> tuple[int, int, int]:
    """Return stored rows, unrecognized records, and malformed records."""
    stored = 0
    unrecognized = 0
    malformed = 0
    for path in paths:
        src = str(path.resolve())
        _delete_source(store, src)
        when = _snapshot_time(path)
        for item in iter_records(path):
            if isinstance(item, ReadError):
                malformed += 1
                continue
            _line, record = item
            if not isinstance(record, dict):
                malformed += 1
                continue
            kind = _kind(record, path)
            if kind is None:
                unrecognized += 1
                continue
            try:
                if kind == "principal":
                    _upsert_principal(store, record, path, when, src)
                elif kind == "role":
                    _upsert_role(store, record, when, src)
                else:
                    _upsert_application(store, record, when, src)
            except (TypeError, ValueError):
                unrecognized += 1
                continue
            stored += 1
    _recompute_privileged(store)
    return stored, unrecognized, malformed


def privileged_names(store: CaseStore) -> set[str]:
    rows = store.execute(
        """
        SELECT object_id, user_principal_name, display_name
        FROM inventory_principals
        WHERE privileged
        """
    ).fetchall()
    names: set[str] = set()
    for object_id, upn, display in rows:
        for value in (object_id, upn, display):
            if value:
                names.add(str(value).strip().lower())
    return names


def annotate_alerts(store: CaseStore, alerts: list[Any]) -> None:
    names = privileged_names(store)
    if not names:
        return
    note = " Target principal was already privileged in the inventory snapshot."
    for alert in alerts:
        entities = getattr(alert, "entities", None) or []
        if not any(str(getattr(entity, "value", "")).strip().lower() in names for entity in entities):
            continue
        description = str(getattr(alert, "description", ""))
        if "already privileged in the inventory snapshot" in description:
            continue
        alert.description = description + note


def _delete_source(store: CaseStore, src: str) -> None:
    for table in ("inventory_principals", "inventory_roles", "inventory_applications"):
        store.execute(f"DELETE FROM {table} WHERE src_file = ?", [src])


def _snapshot_time(path: Path) -> datetime:
    stamp = path.stat().st_mtime
    return datetime.fromtimestamp(stamp, UTC).replace(tzinfo=None)


def _kind(record: dict[str, object], path: Path) -> str | None:
    keys = {str(key).lower() for key in record}
    name = path.name.lower()
    if "principalid" in keys and ("roledefinitionname" in keys or "roledefinitionid" in keys or "rolename" in keys):
        return "role"
    if "appid" in keys or name.startswith("application"):
        return "application" if _text(record, "id", "appId", "objectId") else None
    if "userprincipalname" in keys or "primarysmtpaddress" in keys or "user" in name or "mailbox" in name:
        return "principal" if _text(record, "id", "objectId", "userPrincipalName") else None
    if "group" in name and _text(record, "id", "objectId"):
        return "principal"
    if "role" in name and _text(record, "id", "objectId"):
        return "role"
    return None


def _upsert_principal(store: CaseStore, record: dict[str, object], path: Path, when: datetime, src: str) -> None:
    object_id = _text(record, "id", "objectId", "userPrincipalName")
    if not object_id:
        raise ValueError("missing id")
    upn = _text(record, "userPrincipalName", "PrimarySmtpAddress", "mail")
    display = _text(record, "displayName", "DisplayName") or upn
    name = path.name.lower()
    if "group" in name:
        object_type = "group"
    elif "serviceprincipal" in name:
        object_type = "servicePrincipal"
    elif "mailbox" in name:
        object_type = "mailbox"
    else:
        object_type = "user"
    store.execute(
        """
        INSERT INTO inventory_principals (
            object_id, display_name, user_principal_name, object_type, privileged, snapshot_time, src_file
        ) VALUES (?, ?, ?, ?, false, ?, ?)
        ON CONFLICT (object_id) DO UPDATE SET
            display_name = excluded.display_name,
            user_principal_name = excluded.user_principal_name,
            object_type = excluded.object_type,
            snapshot_time = excluded.snapshot_time,
            src_file = excluded.src_file
        """,
        [object_id, _redact(display), _redact(upn), object_type, when, src],
    )


def _upsert_role(store: CaseStore, record: dict[str, object], when: datetime, src: str) -> None:
    role_name = _text(record, "roleDefinitionName", "roleName", "displayName") or ""
    object_id = _text(record, "id", "objectId") or _text(record, "roleDefinitionId", "principalId")
    if not object_id:
        raise ValueError("missing id")
    members = _members(record)
    store.execute(
        """
        INSERT INTO inventory_roles (
            object_id, display_name, privileged, member_ids, snapshot_time, src_file
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT (object_id) DO UPDATE SET
            display_name = excluded.display_name,
            privileged = excluded.privileged,
            member_ids = excluded.member_ids,
            snapshot_time = excluded.snapshot_time,
            src_file = excluded.src_file
        """,
        [object_id, _redact(role_name), _is_privileged(role_name), json.dumps(members), when, src],
    )


def _upsert_application(store: CaseStore, record: dict[str, object], when: datetime, src: str) -> None:
    object_id = _text(record, "id", "objectId", "appId")
    if not object_id:
        raise ValueError("missing id")
    store.execute(
        """
        INSERT INTO inventory_applications (object_id, display_name, app_id, snapshot_time, src_file)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (object_id) DO UPDATE SET
            display_name = excluded.display_name,
            app_id = excluded.app_id,
            snapshot_time = excluded.snapshot_time,
            src_file = excluded.src_file
        """,
        [object_id, _redact(_text(record, "displayName", "DisplayName")), _text(record, "appId"), when, src],
    )


def _members(record: dict[str, object]) -> list[str]:
    found: list[str] = []
    principal = _text(record, "principalId")
    if principal:
        found.append(principal)
    raw_members = record.get("members")
    if isinstance(raw_members, list):
        for item in raw_members:
            if isinstance(item, dict):
                member = _text(item, "id", "objectId")
            else:
                member = str(item).strip() if item else ""
            if member:
                found.append(member)
    # Keep the list bounded. The boolean on the role row still records the role itself.
    unique: list[str] = []
    for member in found:
        if member not in unique:
            unique.append(member)
        if len(unique) >= _MEMBER_CAP:
            break
    return unique


def _recompute_privileged(store: CaseStore) -> None:
    store.execute("UPDATE inventory_principals SET privileged = false")
    rows = store.execute("SELECT member_ids FROM inventory_roles WHERE privileged").fetchall()
    members: list[str] = []
    for (raw,) in rows:
        try:
            parsed = json.loads(raw or "[]")
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, list):
            members.extend(str(item) for item in parsed if item)
    for object_id in members:
        store.execute(
            """
            INSERT INTO inventory_principals (
                object_id, display_name, user_principal_name, object_type, privileged, snapshot_time, src_file
            ) VALUES (?, '', '', 'principal', true, NULL, '')
            ON CONFLICT (object_id) DO UPDATE SET privileged = true
            """,
            [object_id],
        )


def _is_privileged(name: str) -> bool:
    lowered = name.strip().lower()
    if lowered in _EXACT_PRIVILEGED:
        return True
    return any(role in lowered for role in _PRIVILEGED_ROLES)


def _text(record: dict[str, object], *names: str) -> str:
    lowered = {str(key).lower(): value for key, value in record.items()}
    for name in names:
        value = record.get(name)
        if value in (None, ""):
            value = lowered.get(name.lower())
        if isinstance(value, str) and value.strip():
            return value.strip()[:200]
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)[:200]
    return ""


def _redact(value: str) -> str:
    if not value:
        return ""
    return redact_text(value).text
