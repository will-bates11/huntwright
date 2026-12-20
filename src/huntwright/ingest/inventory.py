"""Load directory snapshots into inventory tables. These rows are not events."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from huntwright.ingest.read import ReadError, iter_records
from huntwright.redact import redact_text
from huntwright.store import CaseStore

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
_RESOURCE_ID_CAP = 2048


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
            _line, outer = item
            if not isinstance(outer, dict):
                malformed += 1
                continue
            for record in _graph_rows(outer):
                if not isinstance(record, dict):
                    unrecognized += 1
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
                    elif kind == "ca_policy":
                        _upsert_ca_policy(store, record, when, src)
                    elif kind == "resource":
                        _upsert_resource(store, record, when, src)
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


_TABLES = (
    "inventory_principals",
    "inventory_roles",
    "inventory_applications",
    "inventory_ca_policies",
    "inventory_resources",
)
# The envelope `az graph query -o json` and the Resource Graph REST API put around rows.
_GRAPH_ENVELOPE = {
    "count",
    "data",
    "skip_token",
    "total_records",
    "totalrecords",
    "$skiptoken",
    "resulttruncated",
    "facets",
}


def _graph_rows(record: dict[str, object]) -> list[object]:
    """Unwrap a Resource Graph result into its rows; any other record is itself."""
    data = record.get("data")
    keys = {str(key).lower() for key in record}
    if isinstance(data, list) and keys <= _GRAPH_ENVELOPE:
        return list(data)
    return [record]


def _delete_source(store: CaseStore, src: str) -> None:
    for table in _TABLES:
        store.execute(f"DELETE FROM {table} WHERE src_file = ?", [src])


def _snapshot_time(path: Path) -> datetime:
    stamp = path.stat().st_mtime
    return datetime.fromtimestamp(stamp, UTC).replace(tzinfo=None)


def _kind(record: dict[str, object], path: Path) -> str | None:
    keys = {str(key).lower() for key in record}
    name = path.name.lower()
    if "principalid" in keys and ("roledefinitionname" in keys or "roledefinitionid" in keys or "rolename" in keys):
        return "role"
    # Microsoft Graph conditionalAccessPolicy: conditions plus grant or session controls.
    if "conditions" in keys and ("grantcontrols" in keys or "sessioncontrols" in keys):
        return "ca_policy" if _text(record, "id") else None
    # Azure Resource Manager and Resource Graph documents.
    if "type" in keys and _text(record, "id").lower().startswith("/subscriptions/"):
        return "resource"
    if "appid" in keys or name.startswith("application"):
        return "application" if _text(record, "id", "appId", "objectId") else None
    if "userprincipalname" in keys or "primarysmtpaddress" in keys or "user" in name or "mailbox" in name:
        return (
            "principal" if _text(record, "id", "objectId", "userPrincipalName", "PrimarySmtpAddress", "Guid") else None
        )
    if "group" in name and _text(record, "id", "objectId"):
        return "principal"
    if "role" in name and _text(record, "id", "objectId"):
        return "role"
    return None


def _upsert_principal(store: CaseStore, record: dict[str, object], path: Path, when: datetime, src: str) -> None:
    name = path.name.lower()
    object_id = ""
    if "mailbox" in name:
        # Exchange (Get-Mailbox, Get-EXOMailbox) gives each mailbox a Guid of its own. Its Id
        # is a display name, and its ExternalDirectoryObjectId is the owner's directory id,
        # which would replace the owner's own row.
        object_id = _text(record, "Guid", "ExchangeGuid")
    object_id = object_id or _text(record, "id", "objectId", "userPrincipalName", "PrimarySmtpAddress")
    if not object_id:
        raise ValueError("missing id")
    upn = _text(record, "userPrincipalName", "PrimarySmtpAddress", "mail")
    display = _text(record, "displayName", "DisplayName") or upn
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


def _upsert_ca_policy(store: CaseStore, record: dict[str, object], when: datetime, src: str) -> None:
    object_id = _text(record, "id")
    if not object_id:
        raise ValueError("missing id")
    conditions = _object(record, "conditions")
    users = _object(conditions, "users")
    apps = _object(conditions, "applications")
    locations = _object(conditions, "locations")
    grant = _object(record, "grantControls")
    session = _object(record, "sessionControls")
    controls = _names(grant.get("builtInControls"))
    strength = _object(grant, "authenticationStrength")
    if strength:
        name = _text(strength, "displayName", "id")
        controls.append(f"authenticationStrength:{name}" if name else "authenticationStrength")
    terms = _names(grant.get("termsOfUse"))
    if terms:
        controls.append("termsOfUse")
    session_names = sorted(str(key)[:60] for key, value in session.items() if value not in (None, False, "", [], {}))
    store.execute(
        """
        INSERT INTO inventory_ca_policies (
            object_id, display_name, state, include_users, exclude_users, include_groups, exclude_groups,
            include_roles, exclude_roles, include_applications, exclude_applications, client_app_types,
            include_locations, exclude_locations, grant_operator, grant_controls, session_controls,
            modified_time, snapshot_time, src_file
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (object_id) DO UPDATE SET
            display_name = excluded.display_name,
            state = excluded.state,
            include_users = excluded.include_users,
            exclude_users = excluded.exclude_users,
            include_groups = excluded.include_groups,
            exclude_groups = excluded.exclude_groups,
            include_roles = excluded.include_roles,
            exclude_roles = excluded.exclude_roles,
            include_applications = excluded.include_applications,
            exclude_applications = excluded.exclude_applications,
            client_app_types = excluded.client_app_types,
            include_locations = excluded.include_locations,
            exclude_locations = excluded.exclude_locations,
            grant_operator = excluded.grant_operator,
            grant_controls = excluded.grant_controls,
            session_controls = excluded.session_controls,
            modified_time = excluded.modified_time,
            snapshot_time = excluded.snapshot_time,
            src_file = excluded.src_file
        """,
        [
            object_id,
            _redact(_text(record, "displayName")),
            _text(record, "state"),
            _json_names(users.get("includeUsers")),
            _json_names(users.get("excludeUsers")),
            _json_names(users.get("includeGroups")),
            _json_names(users.get("excludeGroups")),
            _json_names(users.get("includeRoles")),
            _json_names(users.get("excludeRoles")),
            _json_names(apps.get("includeApplications")),
            _json_names(apps.get("excludeApplications")),
            _json_names(conditions.get("clientAppTypes")),
            _json_names(locations.get("includeLocations")),
            _json_names(locations.get("excludeLocations")),
            _text(grant, "operator"),
            json.dumps(controls[:_MEMBER_CAP]),
            json.dumps(session_names[:_MEMBER_CAP]),
            _when(_text(record, "modifiedDateTime", "createdDateTime")),
            when,
            src,
        ],
    )


def _upsert_resource(store: CaseStore, record: dict[str, object], when: datetime, src: str) -> None:
    # ARM ids are case-insensitive, and exports differ in case, so the key is lowercased.
    # They can run past the 200 characters other fields keep, so they get a longer cap.
    raw_id = record.get("id")
    object_id = raw_id.strip().lower()[:_RESOURCE_ID_CAP] if isinstance(raw_id, str) else ""
    if not object_id:
        raise ValueError("missing id")
    identity = _object(record, "identity")
    principals = [_text(identity, "principalId")]
    assigned = identity.get("userAssignedIdentities")
    if isinstance(assigned, dict):
        principals.extend(_text(value, "principalId") for value in assigned.values() if isinstance(value, dict))
    sku = record.get("sku")
    sku_name = _text(sku, "name") if isinstance(sku, dict) else ""
    # properties and tags are not kept: they are free-form and can hold connection strings.
    store.execute(
        """
        INSERT INTO inventory_resources (
            object_id, name, resource_type, kind, location, resource_group, subscription_id, tenant_id,
            sku, identity_type, identity_principal_ids, managed_by, snapshot_time, src_file
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (object_id) DO UPDATE SET
            name = excluded.name,
            resource_type = excluded.resource_type,
            kind = excluded.kind,
            location = excluded.location,
            resource_group = excluded.resource_group,
            subscription_id = excluded.subscription_id,
            tenant_id = excluded.tenant_id,
            sku = excluded.sku,
            identity_type = excluded.identity_type,
            identity_principal_ids = excluded.identity_principal_ids,
            managed_by = excluded.managed_by,
            snapshot_time = excluded.snapshot_time,
            src_file = excluded.src_file
        """,
        [
            _redact(object_id),
            _redact(_text(record, "name")),
            _text(record, "type").lower(),
            _text(record, "kind"),
            _text(record, "location"),
            _redact(_text(record, "resourceGroup")),
            _text(record, "subscriptionId"),
            _text(record, "tenantId"),
            sku_name,
            _text(identity, "type"),
            _json_names([value for value in principals if value]),
            _redact(_text(record, "managedBy")),
            when,
            src,
        ],
    )


def _object(record: dict[str, object], name: str) -> dict[str, object]:
    value = record.get(name)
    if value is None:
        lowered = {str(key).lower(): item for key, item in record.items()}
        value = lowered.get(name.lower())
    return value if isinstance(value, dict) else {}


def _names(value: object) -> list[str]:
    """String items of a list, trimmed, redacted and capped; anything else is empty."""
    if not isinstance(value, list):
        return []
    found: list[str] = []
    for item in value:
        if isinstance(item, dict):
            text = _text(item, "id", "displayName")
        elif isinstance(item, (str, int)) and not isinstance(item, bool):
            text = str(item).strip()[:200]
        else:
            text = ""
        text = _redact(text)
        if text and text not in found:
            found.append(text)
        if len(found) >= _MEMBER_CAP:
            break
    return found


def _json_names(value: object) -> str:
    return json.dumps(_names(value))


def _when(text: str) -> datetime | None:
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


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
