"""What a Conditional Access policy update took away.

An Entra directory audit record for ``Update conditional access policy`` holds the whole
policy before and after the change, as JSON text in the ``ConditionalAccessPolicy``
modified property (Graph's policy shape). This module compares the two and describes the
ways the policy now protects less: turned off or set to report-only, a grant control
dropped, all users or all applications no longer in scope, or more users, groups, roles,
applications, locations or platforms excluded.

Only counts and fixed control names are written. The excluded ids and the policy's other
values are never copied, because they name people and break-glass accounts.

A change is reported only when the policy was enabled before it. Editing a policy that
is off or in report-only does not change what is enforced.
"""

from __future__ import annotations

from typing import Any

from tracewright.ingest.fields import as_obj

# Policy JSON is a few KB; anything much larger is not a policy and is not parsed.
_VALUE_MAX = 200_000
_PROPERTY = "conditionalaccesspolicy"
# Grant controls named when removed. Other values (custom controls, terms of use ids)
# are counted, not named.
_CONTROLS = {
    "mfa": "MFA",
    "block": "block",
    "compliantdevice": "a compliant device",
    "domainjoineddevice": "a hybrid joined device",
    "approvedapplication": "an approved client app",
    "compliantapplication": "an app protection policy",
    "passwordchange": "a password change",
}
_EXCLUSIONS = (
    ("users", "excludeUsers", "user"),
    ("users", "excludeGroups", "group"),
    ("users", "excludeRoles", "role"),
    ("applications", "excludeApplications", "application"),
    ("locations", "excludeLocations", "location"),
    ("platforms", "excludePlatforms", "platform"),
)
_STATES = {"enabledforreportingbutnotenforced": "set to report-only", "disabled": "turned off"}
# Kinds a change can have, in the order they are written. Severity is read from them.
STATE = "state"
GRANT = "grant"
SCOPE = "scope"
EXCLUSION = "exclusion"


def policy_weakening(view: Any) -> tuple[str, list[str]] | None:
    """A sentence on what an update removed from an enabled policy, and the kinds of change.

    ``view`` is the normalizer's record view (it has ``get`` over several key names). The
    record's targets are read from TargetResources (Graph, diagnostic export, Sentinel) or
    from a Unified Audit Log ModifiedProperties list.
    """
    for old_value, new_value in _policy_pairs(view):
        old = _policy(old_value)
        new = _policy(new_value)
        if old is None or new is None:
            continue
        found = _compare(old, new)
        if found is not None:
            return found
    return None


def _policy_pairs(view: Any) -> list[tuple[object, object]]:
    pairs: list[tuple[object, object]] = []
    targets = as_obj(view.get("TargetResources", "targetResources"))
    if isinstance(targets, list):
        for item in targets[:20]:
            if not isinstance(item, dict):
                continue
            props = item.get("modifiedProperties")
            if not isinstance(props, list):
                continue
            for prop in props[:50]:
                if isinstance(prop, dict) and str(prop.get("displayName") or "").strip().lower() == _PROPERTY:
                    pairs.append((prop.get("oldValue"), prop.get("newValue")))
    props = as_obj(view.get("ModifiedProperties"))
    if isinstance(props, list):
        for prop in props[:50]:
            if isinstance(prop, dict) and str(prop.get("Name") or "").strip().lower() == _PROPERTY:
                pairs.append((prop.get("OldValue"), prop.get("NewValue")))
    return pairs


def _policy(value: object) -> dict[str, Any] | None:
    if isinstance(value, str):
        if len(value) > _VALUE_MAX:
            return None
        value = as_obj(value)
        # Some exports quote the JSON text a second time.
        if isinstance(value, str):
            value = as_obj(value)
    return value if isinstance(value, dict) else None


def _get(record: object, name: str) -> object:
    if not isinstance(record, dict):
        return None
    if name in record:
        return record[name]
    lowered = name.lower()
    for key, value in record.items():
        if str(key).lower() == lowered:
            return value
    return None


def _ids(value: object) -> set[str]:
    if not isinstance(value, list):
        return set()
    found: set[str] = set()
    for item in value[:2000]:
        if isinstance(item, str) and item.strip():
            found.add(item.strip().lower())
        elif isinstance(item, dict):
            key = _get(item, "id")
            if isinstance(key, str) and key.strip():
                found.add(key.strip().lower())
    return found


def _controls(policy: dict[str, Any]) -> set[str]:
    grant = _get(policy, "grantControls")
    names = _ids(_get(grant, "builtInControls"))
    strength = _get(grant, "authenticationStrength")
    if isinstance(strength, dict) and strength:
        names.add("authenticationstrength")
    return names


def _plural(count: int, noun: str) -> str:
    return f"{count} more {noun}{'' if count == 1 else 's'}"


def _compare(old: dict[str, Any], new: dict[str, Any]) -> tuple[str, list[str]] | None:
    old_state = str(_get(old, "state") or "").strip().lower()
    if old_state != "enabled":
        return None
    parts: list[str] = []
    kinds: list[str] = []
    new_state = str(_get(new, "state") or "").strip().lower()
    if new_state in _STATES:
        parts.append(_STATES[new_state])
        kinds.append(STATE)
    before = _controls(old)
    after = _controls(new)
    removed = before - after
    if "mfa" in removed and "authenticationstrength" in after - before:
        # An authentication strength replacing plain MFA asks for as much or more.
        removed.discard("mfa")
    if removed:
        named = [_CONTROLS[key] for key in sorted(removed) if key in _CONTROLS]
        if "authenticationstrength" in removed:
            named.append("an authentication strength")
        others = len(removed) - len(named)
        if "block" in removed:
            named.remove("block")
            parts.append("no longer blocks access")
        if named:
            parts.append("no longer requires " + " or ".join(named))
        if others:
            parts.append(f"dropped {others} other grant control{'' if others == 1 else 's'}")
        kinds.append(GRANT)
    old_operator = str(_get(_get(old, "grantControls"), "operator") or "").strip().upper()
    new_operator = str(_get(_get(new, "grantControls"), "operator") or "").strip().upper()
    if old_operator == "AND" and new_operator == "OR" and len(after) >= 2:
        parts.append("now accepts any one of its grant controls instead of all")
        if GRANT not in kinds:
            kinds.append(GRANT)
    old_conditions = _get(old, "conditions")
    new_conditions = _get(new, "conditions")
    for section, field, label in (
        ("users", "includeUsers", "all users"),
        ("applications", "includeApplications", "all applications"),
    ):
        was_all = "all" in _ids(_get(_get(old_conditions, section), field))
        is_all = "all" in _ids(_get(_get(new_conditions, section), field))
        if was_all and not is_all:
            parts.append(f"no longer applies to {label}")
            if SCOPE not in kinds:
                kinds.append(SCOPE)
    added: list[str] = []
    for section, field, noun in _EXCLUSIONS:
        old_ids = _ids(_get(_get(old_conditions, section), field))
        new_ids = _ids(_get(_get(new_conditions, section), field))
        count = len(new_ids - old_ids)
        if count:
            added.append(_plural(count, noun))
    old_guests = _get(_get(old_conditions, "users"), "excludeGuestsOrExternalUsers")
    new_guests = _get(_get(new_conditions, "users"), "excludeGuestsOrExternalUsers")
    if isinstance(new_guests, dict) and new_guests and not (isinstance(old_guests, dict) and old_guests):
        added.append("guests or external users")
    if added:
        parts.append("now excludes " + ", ".join(added))
        kinds.append(EXCLUSION)
    if not parts:
        return None
    return "; ".join(parts)[:300], kinds
