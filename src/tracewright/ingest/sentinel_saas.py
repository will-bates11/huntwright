"""Rows of Microsoft Sentinel's AWS, Okta and Google Workspace tables, in their vendor's shape.

Sentinel stores these logs in its own columns: `AWSCloudTrail`, `OktaSystemLogs` and the
older `Okta_CL`, and `GoogleWorkspaceReports` and the older `GWorkspace_ReportsAPI_*_CL`
tables. Each row is turned back into the record its vendor writes (a CloudTrail record,
an Okta System Log event, a Reports API activity) so the vendor's own mapping in saas.py
reads it, with the same fields, limits and redaction as an export straight from the
vendor. Nothing here decides what is kept; a column the vendor mapping does not read is
dropped there.
"""

from __future__ import annotations

import re
from typing import Any

from tracewright.jsonutil import loads

# Columns that hold JSON text in an export and an object once parsed. Longer text is
# left unparsed; the vendor mapping reads only named values from these objects.
_JSON_TEXT_MAX = 256 * 1024
# Custom Log V1 tables add a suffix to each column for its type.
_SUFFIX = re.compile(r"_(s|d|b|t|g)$")
_FLAT_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}(?:_[A-Za-z][A-Za-z0-9]{0,63}){0,7}$")
_WORKSPACE_TABLE = re.compile(r"^GWorkspace_ReportsAPI_([a-z_]{1,40})_CL$")
# Keys of a Reports API activity. Everything else in an older Workspace row is one of the
# event's parameters.
_WORKSPACE_KEYS = {"kind", "id", "etag", "actor", "ipAddress", "event_name", "event_type", "ownerDomain"}
_WORKSPACE_FLAT_KEYS = {
    "kind",
    "etag",
    "ipAddress",
    "event_name",
    "event_type",
    "ownerDomain",
    "id_time",
    "id_applicationName",
    "id_customerId",
    "id_uniqueQualifier",
    "actor_email",
    "actor_profileId",
    "actor_callerType",
    "actor_key",
}
# Log Analytics columns every table has, never part of the vendor's record.
_LOG_ANALYTICS_COLUMNS = {
    "TenantId",
    "SourceSystem",
    "MG",
    "ManagementGroupName",
    "TimeGenerated",
    "Computer",
    "RawData",
    "Type",
    "_ResourceId",
    "_BilledSize",
    "_IsBillable",
    "_SubscriptionId",
    "_TimeReceived",
    "_ItemId",
}
_PARAMETERS_MAX = 200


def sentinel_native(record: dict[str, Any]) -> dict[str, Any] | None:
    """The vendor-shaped record for a row of one of these tables, otherwise None."""
    table = record.get("Type")
    if table == "AWSCloudTrail" or (table is None and _looks_like_cloudtrail_row(record)):
        return _cloudtrail(record)
    if table == "OktaSystemLogs" or (table is None and _looks_like_okta_row(record)):
        return _okta_system_logs(record)
    if table == "Okta_CL" or (table is None and "eventType_s" in record and "published_t" in record):
        return _okta_custom_log(record)
    if table == "GoogleWorkspaceReports" or (table is None and _looks_like_workspace_row(record)):
        return _workspace_reports(record)
    application = None
    if isinstance(table, str):
        match = _WORKSPACE_TABLE.fullmatch(table)
        if match is None:
            return None
        application = match.group(1)
    if application is not None or _looks_like_workspace_custom_row(record):
        return _workspace_custom_log(record, application)
    return None


def _looks_like_cloudtrail_row(record: dict[str, Any]) -> bool:
    return (
        isinstance(record.get("EventSource"), str)
        and isinstance(record.get("EventName"), str)
        and "TimeGenerated" in record
        and ("UserIdentityType" in record or "AwsEventId" in record)
    )


def _looks_like_okta_row(record: dict[str, Any]) -> bool:
    return (
        isinstance(record.get("EventOriginalType"), str) and "EventOriginalUid" in record and "TimeGenerated" in record
    )


def _looks_like_workspace_row(record: dict[str, Any]) -> bool:
    return isinstance(record.get("IdApplicationName"), str) and "IdTime" in record and "EventName" in record


def _looks_like_workspace_custom_row(record: dict[str, Any]) -> bool:
    if "event_name_s" in record:
        return "id_time_t" in record or "id_applicationName_s" in record
    return (
        isinstance(record.get("event_name"), str)
        and isinstance(record.get("id"), dict)
        and isinstance(record.get("actor"), dict)
        and "events" not in record
    )


def _json(value: object) -> object:
    """A dynamic column, which an export writes as an object or as JSON text."""
    if isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] in {"{", "["} and len(stripped) <= _JSON_TEXT_MAX:
            try:
                return loads(stripped)
            except ValueError:
                return None
        return None
    return value


def _flag(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    return None


_NUMBER = re.compile(r"^-?\d{1,15}(\.\d{1,15})?$")


def _number(value: object) -> object:
    """A number column, which an export may write as text."""
    if isinstance(value, str) and _NUMBER.fullmatch(value.strip()):
        number = float(value)
        return int(number) if number.is_integer() else number
    return value


def _drop_empty(value: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, item in value.items():
        if isinstance(item, dict):
            item = _drop_empty(item)
        if item in (None, "", {}, []):
            continue
        out[key] = item
    return out


# AWSCloudTrail -------------------------------------------------------------------------


def _cloudtrail(row: dict[str, Any]) -> dict[str, Any]:
    mfa = _flag(row.get("SessionMfaAuthenticated"))
    identity = {
        "type": row.get("UserIdentityType"),
        "arn": row.get("UserIdentityArn"),
        "accountId": row.get("UserIdentityAccountId"),
        "principalId": row.get("UserIdentityPrincipalid"),
        "accessKeyId": row.get("UserIdentityAccessKeyId"),
        "userName": row.get("UserIdentityUserName"),
        "invokedBy": row.get("UserIdentityInvokedBy"),
        "sessionContext": {
            "sessionIssuer": {
                "type": row.get("SessionIssuerType"),
                "arn": row.get("SessionIssuerArn"),
                "userName": row.get("SessionIssuerUserName"),
                "principalId": row.get("SessionIssuerPrincipalId"),
                "accountId": row.get("SessionIssuerAccountId"),
            },
            "attributes": {
                "mfaAuthenticated": None if mfa is None else str(mfa).lower(),
                "creationDate": row.get("SessionCreationDate"),
            },
        },
    }
    native = {
        # The connector stores the record's eventTime as TimeGenerated.
        "eventTime": row.get("TimeGenerated"),
        "eventVersion": row.get("EventVersion") or "sentinel",
        "eventSource": row.get("EventSource"),
        "eventName": row.get("EventName"),
        "awsRegion": row.get("AWSRegion"),
        "sourceIPAddress": row.get("SourceIpAddress"),
        "userAgent": row.get("UserAgent"),
        "errorCode": row.get("ErrorCode"),
        "errorMessage": row.get("ErrorMessage"),
        "eventType": row.get("EventTypeName"),
        "eventCategory": row.get("Category"),
        "readOnly": _flag(row.get("ReadOnly")),
        "managementEvent": _flag(row.get("ManagementEvent")),
        "recipientAccountId": row.get("RecipientAccountId"),
        "eventID": row.get("AwsEventId"),
        "requestID": row.get("AwsRequestId") or row.get("AwsRequestId_"),
        "vpcEndpointId": row.get("VpcEndpointId"),
        "userIdentity": _drop_empty(identity),
        "requestParameters": _json(row.get("RequestParameters")),
        "responseElements": _json(row.get("ResponseElements")),
        "additionalEventData": _json(row.get("AdditionalEventData")),
        "resources": _json(row.get("Resources")),
    }
    out = _drop_empty(native)
    out.setdefault("userIdentity", {})
    return out


# Okta ----------------------------------------------------------------------------------


def _okta_system_logs(row: dict[str, Any]) -> dict[str, Any]:
    latitude, longitude = row.get("SrcGeoLatitude"), row.get("SrcGeoLongtitude", row.get("SrcGeoLongitude"))
    native = {
        "uuid": row.get("EventOriginalUid"),
        "published": row.get("TimeGenerated"),
        "eventType": row.get("EventOriginalType"),
        "legacyEventType": row.get("LegacyEventType"),
        "displayMessage": row.get("EventMessage"),
        "severity": row.get("OriginalSeverity") or row.get("EventSeverity"),
        "version": row.get("Version"),
        "actor": {
            "id": row.get("ActorUserId") or row.get("OriginalUserId"),
            "type": row.get("OriginalUserType"),
            "alternateId": row.get("OriginalActorAlternateId") or row.get("ActorUsername"),
            "displayName": row.get("ActorDisplayName"),
            "detailEntry": _json(row.get("ActorDetailEntry")),
        },
        "client": {
            "ipAddress": row.get("SrcIpAddr"),
            "zone": row.get("SrcZone"),
            "device": row.get("OriginalClientDevice") or row.get("SrcDeviceType"),
            "id": row.get("SrcDvcId"),
            "userAgent": {"rawUserAgent": row.get("HttpUserAgent"), "os": row.get("SrcDvcOs")},
            "geographicalContext": {
                "city": row.get("SrcGeoCity"),
                "state": row.get("SrcGeoRegion"),
                "country": row.get("SrcGeoCountry"),
                "postalCode": row.get("SrcGeoPostalCode"),
                "geolocation": {"lat": latitude, "lon": longitude},
            },
        },
        "outcome": {
            "result": row.get("OriginalOutcomeResult") or row.get("EventResult"),
            "reason": row.get("EventOriginalResultDetails"),
        },
        "target": _json(row.get("OriginalTarget")),
        "transaction": {"type": row.get("TransactionType"), "id": row.get("TransactionId")},
        "debugContext": {"debugData": _json(row.get("DebugData"))},
        "authenticationContext": {
            "authenticationProvider": row.get("AuthenticationContextAuthenticationProvider"),
            "authenticationStep": row.get("AuthenticationContextAuthenticationStep"),
            "credentialProvider": row.get("AuthenticationContextCredentialProvider"),
            "interface": row.get("AuthenticationContextInterface"),
            "externalSessionId": row.get("ActorSessionId"),
            "issuer": {
                "id": row.get("AuthenticationContextIssuerId"),
                "type": row.get("AuthenticationContextIssuerType"),
            },
        },
        "securityContext": {
            "asNumber": row.get("SecurityContextAsNumber"),
            "asOrg": row.get("SecurityContextAsOrg"),
            "isp": row.get("SrcIsp"),
            "domain": row.get("SecurityContextDomain"),
            "isProxy": _flag(row.get("SecurityContextIsProxy")),
        },
        "request": _json(row.get("Request")),
    }
    return _okta_shape(native)


def _okta_custom_log(row: dict[str, Any]) -> dict[str, Any]:
    native = _unflatten(row)
    native["target"] = _json(native.get("target"))
    native["request"] = {"ipChain": _json(_obj(native.get("request")).get("ipChain"))}
    return _okta_shape(native)


def _okta_shape(native: dict[str, Any]) -> dict[str, Any]:
    out = _drop_empty(native)
    # The vendor mapping recognises an Okta event by its actor and outcome objects.
    out.setdefault("actor", {})
    out.setdefault("outcome", {})
    return out


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _unflatten(row: dict[str, Any]) -> dict[str, Any]:
    """Nest a Custom Log V1 row's columns by the underscores in their names.

    Okta's and Google's own keys are camelCase, so an underscore in a column name is
    where Log Analytics joined two levels. Booleans come back as booleans.
    """
    nested: dict[str, Any] = {}
    for column, value in row.items():
        if column in _LOG_ANALYTICS_COLUMNS or not isinstance(column, str):
            continue
        suffix = _SUFFIX.search(column)
        name = column[: suffix.start()] if suffix else column
        if not _FLAT_KEY.fullmatch(name):
            continue
        if suffix and suffix.group(1) == "b":
            flagged = _flag(value)
            value = flagged if flagged is not None else value
        elif suffix and suffix.group(1) == "d":
            value = _number(value)
        node = nested
        parts = name.split("_")
        for part in parts[:-1]:
            child = node.get(part)
            if not isinstance(child, dict):
                child = {}
                node[part] = child
            node = child
        node[parts[-1]] = value
    return nested


# Google Workspace ----------------------------------------------------------------------


def _parameter(name: str, value: object) -> dict[str, Any] | None:
    value = _json(value) if isinstance(value, str) and value.strip()[:1] in {"[", "{"} else value
    if isinstance(value, bool):
        return {"name": name, "boolValue": value}
    if isinstance(value, (int, float)):
        return {"name": name, "intValue": str(value)}
    if isinstance(value, list):
        return {"name": name, "multiValue": [str(item) for item in value if isinstance(item, (str, int, float))]}
    if isinstance(value, str):
        return {"name": name, "value": value}
    return None


def _epoch(value: object) -> object:
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return value


def _workspace_reports(row: dict[str, Any]) -> dict[str, Any]:
    parameters = _json(row.get("EventParameters"))
    if isinstance(parameters, dict):
        # Some exports write the parameters as a name-to-value object.
        parameters = [p for p in (_parameter(str(k), v) for k, v in parameters.items()) if p is not None]
    if not isinstance(parameters, list):
        parameters = []
    native = {
        "kind": row.get("Kind") or "admin#reports#activity",
        "id": {
            "time": _epoch(row.get("IdTime")) or row.get("TimeGenerated"),
            "applicationName": row.get("IdApplicationName"),
            "customerId": row.get("IdCustomerId"),
            "uniqueQualifier": row.get("IdUniqueQualifier"),
        },
        "actor": {
            "email": row.get("ActorEmail"),
            "profileId": row.get("ActorProfileId"),
            "callerType": row.get("ActorCallerType"),
            "key": row.get("ActorKey"),
        },
        "ipAddress": row.get("SrcIpAddr"),
        "ownerDomain": row.get("OwnerDomain"),
        "events": [
            {"type": row.get("EventType"), "name": row.get("EventName"), "parameters": parameters[:_PARAMETERS_MAX]}
        ],
    }
    return _workspace_shape(native)


def _workspace_custom_log(row: dict[str, Any], application: str | None) -> dict[str, Any]:
    """An older Workspace connector's row: the activity's keys beside one event's parameters.

    The connector's function wrote each event as its own row, with the event's parameters
    as columns named as Google names them. A row from Log Analytics has a type suffix on
    each column; one taken from the function's output has none.
    """
    suffixed = "event_name_s" in row
    keys: dict[str, Any] = {}
    parameters: list[dict[str, Any]] = []
    for column, value in row.items():
        if not isinstance(column, str) or column in _LOG_ANALYTICS_COLUMNS:
            continue
        name = column
        if suffixed:
            suffix = _SUFFIX.search(column)
            if suffix is None:
                continue
            name = column[: suffix.start()]
            if suffix.group(1) == "b":
                flagged = _flag(value)
                value = flagged if flagged is not None else value
        if name in _WORKSPACE_KEYS or name in _WORKSPACE_FLAT_KEYS:
            keys[name] = value
        elif len(parameters) < _PARAMETERS_MAX and _FLAT_KEY.fullmatch(name):
            parameter = _parameter(name, value)
            if parameter is not None:
                parameters.append(parameter)
    ident = _obj(keys.get("id"))
    actor = _obj(keys.get("actor"))
    native = {
        "kind": keys.get("kind") or "admin#reports#activity",
        "etag": keys.get("etag"),
        "id": {
            "time": ident.get("time") or keys.get("id_time") or row.get("TimeGenerated"),
            "applicationName": ident.get("applicationName") or keys.get("id_applicationName") or application,
            "customerId": ident.get("customerId") or keys.get("id_customerId"),
            "uniqueQualifier": ident.get("uniqueQualifier") or keys.get("id_uniqueQualifier"),
        },
        "actor": {
            "email": actor.get("email") or keys.get("actor_email"),
            "profileId": actor.get("profileId") or keys.get("actor_profileId"),
            "callerType": actor.get("callerType") or keys.get("actor_callerType"),
            "key": actor.get("key") or keys.get("actor_key"),
        },
        "ipAddress": keys.get("ipAddress"),
        "ownerDomain": keys.get("ownerDomain"),
        "events": [{"type": keys.get("event_type"), "name": keys.get("event_name"), "parameters": parameters}],
    }
    return _workspace_shape(native)


def _workspace_shape(native: dict[str, Any]) -> dict[str, Any]:
    events = native.pop("events")
    out = _drop_empty(native)
    out["events"] = [_drop_empty(event) for event in events]
    out.setdefault("actor", {})
    out.setdefault("id", {})
    return out
