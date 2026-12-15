"""Map AWS CloudTrail, Okta System Log, Google Workspace, Google Cloud, Kubernetes, GitHub and
Atlassian Data Center audit records, and OpenCanary honeypot events, onto events.

Each source is recognised by keys its own exports always carry, so a file needs no
particular name. Only named fields are copied: request bodies, policy documents and
debug blobs can hold secrets or bulk data and are never stored whole.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from tracewright.ingest.fields import ip, text
from tracewright.ingest.sentinel_saas import sentinel_native
from tracewright.jsonutil import dumps, loads
from tracewright.models import Event
from tracewright.redact import fingerprint, redact_command_line
from tracewright.timeutil import parse_time


def saas_event(record: dict[str, Any]) -> Event | None:
    """Return an event when the record is from one of these sources, otherwise None."""
    native = sentinel_native(record)
    if native is not None:
        record = native
    detail = record.get("detail")
    # EventBridge delivers CloudTrail records inside "detail".
    if isinstance(detail, dict) and _is_cloudtrail(detail):
        return _cloudtrail(detail)
    if _is_cloudtrail(record):
        return _cloudtrail(record)
    if _is_okta(record):
        return _okta(record)
    if _is_workspace(record):
        return _workspace(record)
    if _is_gcp_audit(record):
        return _gcp_audit(record)
    if _is_k8s_audit(record):
        return _k8s_audit(record)
    if _is_github_audit(record):
        return _github_audit(record)
    if _is_atlassian_audit(record):
        return _atlassian_audit(record)
    if _is_opencanary(record):
        return _opencanary(record)
    return None


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _scalar(value: object, limit: int = 200) -> str | int | float | bool | None:
    if isinstance(value, bool) or (isinstance(value, (int, float)) and not isinstance(value, bool)):
        return value
    return text(value, limit)


# AWS CloudTrail ----------------------------------------------------------------------


def _is_cloudtrail(record: dict[str, Any]) -> bool:
    return (
        isinstance(record.get("eventSource"), str)
        and isinstance(record.get("eventName"), str)
        and "eventTime" in record
        and ("userIdentity" in record or "eventVersion" in record)
    )


# Request parameters that name what a call acted on. Anything else in the request (policy
# documents, tags, user data) is left out.
_AWS_RESOURCE_PARAMETERS = (
    "roleName",
    "policyArn",
    "policyName",
    "groupName",
    "bucketName",
    "trailName",
    "name",
    "keyId",
    "roleArn",
    "instanceProfileName",
    "serialNumber",
    "secretId",
    "functionName",
    "dBInstanceIdentifier",
    "detectorId",
    "logGroupName",
)


def _aws_user(identity: dict[str, Any]) -> str | None:
    kind = text(identity.get("type"), 40)
    if kind == "Root":
        return "root"
    if kind == "AWSService":
        return text(identity.get("invokedBy"), 200)
    name = text(identity.get("userName"), 200)
    if name and name != "HIDDEN_DUE_TO_SECURITY_REASONS":
        return name
    arn = text(identity.get("arn"), 400)
    if kind == "AssumedRole" and arn and ":assumed-role/" in arn:
        # arn:aws:sts::123:assumed-role/RoleName/SessionName
        return arn.split(":assumed-role/", 1)[1] or None
    if arn and "/" in arn:
        return arn.rsplit("/", 1)[1] or None
    return None


_POLICY_DOCUMENT_MAX = 131_072
_POLICY_WRITES = frozenset({"CreatePolicy", "CreatePolicyVersion", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"})


def _star(value: object) -> bool:
    items = value if isinstance(value, list) else [value]
    return any(isinstance(item, str) and item.strip() in {"*", "*:*"} for item in items)


def _grants_everything(document: object) -> bool | None:
    """True when an Allow statement grants every action on every resource.

    CloudTrail logs the policy as a JSON string, URL-encoded by some API paths. Only this
    flag is kept; the document itself is not stored.
    """
    if not isinstance(document, str) or len(document) > _POLICY_DOCUMENT_MAX:
        return None
    raw = document.strip()
    if raw.startswith("%7B") or raw.startswith("%7b"):
        raw = unquote(raw)
    try:
        parsed = loads(raw)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    statements = parsed.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return None
    for statement in statements[:100]:
        if not isinstance(statement, dict) or str(statement.get("Effect", "")).lower() != "allow":
            continue
        if _star(statement.get("Action")) and _star(statement.get("Resource")):
            return True
    return False


_PUBLIC_ACCESS_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,79}")
_LAYERS_MAX = 10
_CONTAINERS_MAX = 5


def _flag(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    return None


def _request_values(request: dict[str, Any]) -> dict[str, object]:
    """Request values that community rules check and that cannot hold a secret.

    Only on/off flags, a versioning state, an instance attribute's name and Lambda layer
    ARNs are kept, under their CloudTrail paths. Policy documents, user data, tags and the
    rest of the request stay out.
    """
    kept: dict[str, object] = {}
    enable = _flag(request.get("enable"))
    if enable is not None:
        kept["enable"] = enable
    block = _obj(request.get("PublicAccessBlockConfiguration"))
    flags = {key: flag for key in _PUBLIC_ACCESS_FLAGS if (flag := _flag(block.get(key))) is not None}
    if flags:
        kept["PublicAccessBlockConfiguration"] = flags
    versioning = _obj(request.get("VersioningConfiguration"))
    status = versioning.get("Status")
    if status in {"Enabled", "Suspended"}:
        kept["VersioningConfiguration"] = {"Status": status}
    attribute = request.get("attribute")
    if isinstance(attribute, str) and _NAME.fullmatch(attribute):
        kept["attribute"] = attribute
    layers = request.get("layers")
    if isinstance(layers, list):
        arns = [arn for item in layers[:_LAYERS_MAX] if (arn := text(item, 200)) and arn.startswith("arn:")]
        if arns:
            kept["layers"] = arns
    return kept


def _response_values(response: dict[str, Any]) -> dict[str, object]:
    """Response values that community rules check and that cannot hold a secret."""
    kept: dict[str, object] = {}
    console = text(response.get("ConsoleLogin"), 40)
    if console:
        kept["ConsoleLogin"] = console
    public = _flag(response.get("publiclyAccessible"))
    if public is not None:
        kept["publiclyAccessible"] = public
    # CloudTrail masks a pending master password, but only its presence is kept, as a
    # fixed mask, so no value a service might log in clear is ever stored.
    pending = _obj(response.get("pendingModifiedValues"))
    if pending.get("masterUserPassword"):
        kept["pendingModifiedValues"] = {"masterUserPassword": "****"}
    state = text(_obj(response.get("exportTask")).get("state"), 40)
    if state:
        kept["exportTask"] = {"state": state}
    return kept


def _container_commands(request: dict[str, Any]) -> str | None:
    """Container commands from a task definition, with secrets redacted as on hosts."""
    definitions = request.get("containerDefinitions")
    if not isinstance(definitions, list):
        return None
    commands: list[str] = []
    for definition in definitions[:_CONTAINERS_MAX]:
        command = _obj(definition).get("command")
        if isinstance(command, list):
            joined = " ".join(str(part)[:400] for part in command[:50] if isinstance(part, (str, int)))
            if joined:
                commands.append(redact_command_line(joined[:800]).text)
    return " | ".join(commands) or None


def _cloudtrail(record: dict[str, Any]) -> Event:
    identity = _obj(record.get("userIdentity"))
    request = _obj(record.get("requestParameters"))
    response = _obj(record.get("responseElements"))
    additional = _obj(record.get("additionalEventData"))
    source = text(record.get("eventSource"), 200) or ""
    name = text(record.get("eventName"), 200)
    error = text(record.get("errorCode"), 200)
    console = text(response.get("ConsoleLogin"), 40)

    if source == "signin.amazonaws.com":
        category = "authentication" if name in {"ConsoleLogin", "CheckMfa"} else "session"
    elif source in {"iam.amazonaws.com", "sts.amazonaws.com", "sso.amazonaws.com"}:
        category = "iam"
    else:
        category = "cloud"
    if error or (console and console.lower() == "failure"):
        outcome = "failure"
    else:
        outcome = "success"

    resource = None
    for key in _AWS_RESOURCE_PARAMETERS:
        resource = text(request.get(key), 400)
        if resource:
            break

    extra: dict[str, object] = {}
    for key, value in (
        ("identityType", identity.get("type")),
        ("eventType", record.get("eventType")),
        ("readOnly", record.get("readOnly")),
        ("errorCode", error),
        ("errorMessage", record.get("errorMessage")),
        ("MFAUsed", additional.get("MFAUsed")),
        ("ConsoleLogin", console),
        ("mfaAuthenticated", _obj(_obj(identity.get("sessionContext")).get("attributes")).get("mfaAuthenticated")),
        ("setAsDefault", request.get("setAsDefault")),
    ):
        kept = _scalar(value)
        if kept is not None:
            extra[key] = kept
    if name in _POLICY_WRITES:
        grants = _grants_everything(request.get("policyDocument"))
        if grants is not None:
            extra["grantsAllActions"] = grants
    if request:
        extra["requestParameters"] = ",".join(sorted(str(key)[:60] for key in list(request)[:30]))
    request_values = _request_values(request)
    if request_values:
        extra["requestValues"] = request_values
    response_values = _response_values(response)
    if response_values:
        extra["responseValues"] = response_values
    commands = _container_commands(request)
    if commands:
        extra["containerCommands"] = commands
    issuer = text(_obj(_obj(identity.get("sessionContext")).get("sessionIssuer")).get("type"), 40)
    if issuer:
        extra["sessionIssuerType"] = issuer

    account = text(record.get("recipientAccountId"), 40) or text(identity.get("accountId"), 40)
    user = _aws_user(identity)
    # The access key ID ties calls made with one credential together. Long-term AKIA keys
    # are stored only as a fingerprint, matching how they are redacted from text fields;
    # temporary ASIA keys name a session and expire, so they are kept as the session id.
    access_key = text(identity.get("accessKeyId"), 128)
    session = access_key if access_key and access_key.startswith("ASIA") else None
    token = fingerprint(access_key) if access_key and access_key.startswith(("AKIA", "ASIA")) else None
    return Event(
        event_time=parse_time(record.get("eventTime")),
        event_category=category,
        event_type="start" if category == "authentication" else "info",
        event_action=name,
        event_outcome=outcome,
        event_dataset="cloudtrail",
        event_provider="aws",
        log_product="aws",
        log_service="cloudtrail",
        event_code=error,
        message=text(record.get("errorMessage"), 500),
        user_name=user,
        user_id=text(identity.get("arn"), 400),
        # CreateAccessKey without a userName makes a key for the caller; the response
        # names that user.
        target_user_name=text(request.get("userName"), 200)
        or text(_obj(response.get("accessKey")).get("userName"), 200),
        target_resource=resource,
        source_ip=ip(record.get("sourceIPAddress")),
        user_agent=text(record.get("userAgent"), 800),
        session_id=session,
        token_hash=token,
        cloud_provider="aws",
        cloud_account_id=account,
        cloud_region=text(record.get("awsRegion"), 40),
        cloud_service=source or None,
        extra=dumps(extra),
    )


# Okta System Log ---------------------------------------------------------------------


def _is_okta(record: dict[str, Any]) -> bool:
    return (
        isinstance(record.get("eventType"), str)
        and "published" in record
        and isinstance(record.get("actor"), dict)
        and isinstance(record.get("outcome"), dict)
    )


_OKTA_OUTCOME = {"success": "success", "allow": "success", "failure": "failure", "deny": "failure"}


def _okta_category(event_type: str) -> str:
    if event_type == "user.session.start" or event_type.startswith("user.authentication."):
        return "authentication"
    if event_type.startswith(("user.session.", "policy.evaluate_sign_on")):
        return "session"
    if event_type.startswith("security."):
        return "alert"
    if event_type.startswith(("user.", "group.", "system.", "application.", "app.", "device.")):
        return "iam"
    return "other"


def _okta_severity(value: object) -> str | None:
    level = (text(value, 20) or "").lower()
    return {"debug": "low", "info": "info", "warn": "medium", "error": "high"}.get(level)


def _okta_targets(record: dict[str, Any]) -> tuple[str | None, str | None]:
    targets = record.get("target")
    if not isinstance(targets, list):
        return None, None
    user = None
    names: list[str] = []
    for item in targets[:10]:
        if not isinstance(item, dict):
            continue
        kind = text(item.get("type"), 40)
        alternate = text(item.get("alternateId"), 200)
        display = text(item.get("displayName"), 200)
        if kind == "User" and user is None:
            user = alternate if alternate and alternate != "unknown" else display
            continue
        label = display or (alternate if alternate != "unknown" else None)
        if label and label not in names:
            names.append(f"{kind}: {label}" if kind else label)
    return user, ", ".join(names[:5]) or None


def _okta_target_names(record: dict[str, Any]) -> list[str]:
    targets = record.get("target")
    if not isinstance(targets, list):
        return []
    names: list[str] = []
    for item in targets[:10]:
        if isinstance(item, dict):
            display = text(item.get("displayName"), 200)
            if display and display != "unknown" and display not in names:
                names.append(display)
    return names


# A path segment that looks like an opaque token or id: long, URL-safe, with a digit.
_OPAQUE_SEGMENT = re.compile(r"^[A-Za-z0-9_.~-]{16,}$")


def _request_path(request: str) -> str:
    """An Okta request URI without the parts that can hold secrets.

    The query string and fragment can carry authorization codes and tokens, and some
    paths carry one too (password reset and activation links end in a recovery or
    activation token), so the query is dropped and opaque segments are masked. Rules
    match on the path's words (admin, authorize), which are kept.
    """
    path = request.split("?", 1)[0].split("#", 1)[0]
    segments = [
        "{token}" if _OPAQUE_SEGMENT.match(part) and any(ch.isdigit() for ch in part) else part
        for part in path.split("/")
    ]
    return "/".join(segments)[:400]


def _okta(record: dict[str, Any]) -> Event:
    actor = _obj(record.get("actor"))
    client = _obj(record.get("client"))
    outcome = _obj(record.get("outcome"))
    context = _obj(record.get("authenticationContext"))
    security = _obj(record.get("securityContext"))
    debug = _obj(_obj(record.get("debugContext")).get("debugData"))
    geo = _obj(client.get("geographicalContext"))
    event_type = text(record.get("eventType"), 200) or ""
    category = _okta_category(event_type)
    result = (text(outcome.get("result"), 40) or "").lower()
    target_user, target_resource = _okta_targets(record)
    user = text(actor.get("alternateId"), 200)
    if user == "unknown":
        user = text(actor.get("displayName"), 200)
    # ThreatInsight and rate-limit events name an address as the actor, not an account.
    if user and ip(user):
        user = None
    session = text(context.get("externalSessionId"), 128)
    if session == "unknown":
        session = None

    extra: dict[str, object] = {}
    for key, value in (
        ("result", outcome.get("result")),
        ("reason", outcome.get("reason")),
        ("actorType", actor.get("type")),
        ("legacyEventType", record.get("legacyEventType")),
        ("transactionType", _obj(record.get("transaction")).get("type")),
        ("city", geo.get("city")),
        ("country", geo.get("country")),
        ("asOrg", security.get("asOrg")),
        ("isProxy", security.get("isProxy")),
        ("threatSuspected", debug.get("threatSuspected")),
        ("credentialType", context.get("credentialType")),
        ("authenticationStep", context.get("authenticationStep")),
        ("factor", debug.get("factor")),
        ("behaviors", debug.get("behaviors")),
        ("risk", debug.get("risk")),
    ):
        kept = _scalar(value, 400)
        if kept is not None:
            extra[key] = kept
    request = text(debug.get("requestUri"), 2000)
    if request:
        extra["requestUri"] = _request_path(request)
    # Every target's name, as a list, so a rule can match any one of them (see sigma.py).
    names = _okta_target_names(record)
    if names:
        extra["targetDisplayNames"] = names
    # Okta's risk and behavior summary, a JSON text that rules search for words in.
    security_data = text(debug.get("logOnlySecurityData"), 2000)
    if security_data:
        extra["logOnlySecurityData"] = security_data

    alert = event_type.startswith("security.threat.")
    return Event(
        event_time=parse_time(record.get("published")),
        event_kind="alert" if alert else "event",
        event_category=category,
        event_type="start" if category == "authentication" else "info",
        event_action=event_type,
        event_outcome=_OKTA_OUTCOME.get(result, "unknown"),
        event_dataset="okta.system",
        event_provider="okta",
        log_product="okta",
        log_service="okta",
        event_code=text(outcome.get("reason"), 200),
        message=text(record.get("displayMessage"), 500),
        user_name=user,
        user_id=text(actor.get("id"), 100),
        user_email=user if user and "@" in user else None,
        target_user_name=target_user,
        target_resource=target_resource,
        source_ip=ip(client.get("ipAddress")),
        user_agent=text(_obj(client.get("userAgent")).get("rawUserAgent"), 800),
        session_id=session,
        rule_name="Okta ThreatInsight" if alert else None,
        severity=_okta_severity(record.get("severity")),
        extra=dumps(extra),
    )


# Google Workspace Reports API --------------------------------------------------------


def _is_workspace(record: dict[str, Any]) -> bool:
    if record.get("kind") == "admin#reports#activity":
        return True
    ident = record.get("id")
    return (
        isinstance(ident, dict)
        and isinstance(ident.get("applicationName"), str)
        and "time" in ident
        and isinstance(record.get("actor"), dict)
    )


# Parameters that name who or what an event acted on, in order of preference.
_GWS_TARGET_USER = ("affected_email_address", "USER_EMAIL", "target_user", "target_user_email")
_GWS_RESOURCE = (
    "doc_title",
    "ROLE_NAME",
    "GROUP_EMAIL",
    "app_name",
    "SETTING_NAME",
    "DOMAIN_NAME",
    "client_id",
)
# Parameters copied to extra. Values of other parameters (scopes, message bodies, old
# setting values, and new ones other than true or false) are left out.
_GWS_EXTRA = (
    "SETTING_NAME",
    "login_type",
    "login_challenge_method",
    "login_challenge_status",
    "is_suspicious",
    "is_second_factor",
    "visibility",
    "doc_type",
    "owner_is_shared_drive",
)
_GWS_PARAMETERS_MAX = 200


def _gws_parameters(events: list[dict[str, Any]]) -> dict[str, object]:
    params: dict[str, object] = {}
    for item in events:
        raw = item.get("parameters")
        if not isinstance(raw, list):
            continue
        for param in raw[:_GWS_PARAMETERS_MAX]:
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            if not isinstance(name, str) or name in params:
                continue
            if "multiValue" in param and isinstance(param["multiValue"], list):
                values = [text(value, 100) for value in param["multiValue"][:20]]
                params[name] = ",".join(dict.fromkeys(value for value in values if value))
                continue
            for key in ("value", "boolValue", "intValue"):
                if key in param:
                    kept = _scalar(param[key], 400)
                    if kept is not None:
                        params[name] = kept
                    break
    return params


def _gws_switch(value: object) -> str | None:
    """A setting's new value, kept only when it turns the setting on or off.

    Other new values can be keys, certificates or addresses, so they are not stored; an
    on or off value is enough to see a protection such as 2-step verification turned off.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower()
    return None


def _gws_category(application: str, name: str) -> str:
    if application == "login":
        if name.startswith("login_"):
            return "authentication"
        if name == "logout":
            return "session"
        return "iam"
    if application in {"admin", "token", "groups", "user_accounts", "saml"}:
        return "authentication" if application == "saml" else "iam"
    if application == "drive":
        return "file"
    return "cloud"


def _gws_outcome(name: str, params: dict[str, object]) -> str:
    status = str(params.get("login_challenge_status", "")).lower()
    if "failed" in status:
        return "failure"
    if "passed" in status:
        return "success"
    lowered = name.lower()
    if "failure" in lowered or lowered.endswith("_failed"):
        return "failure"
    return "success"


def _workspace(record: dict[str, Any]) -> Event:
    ident = _obj(record.get("id"))
    actor = _obj(record.get("actor"))
    raw_events = record.get("events")
    if not isinstance(raw_events, list):
        raw_events = [record.get("event")]
    events = [item for item in raw_events[:20] if isinstance(item, dict)]
    first = events[0] if events else {}
    application = (text(ident.get("applicationName"), 60) or "unknown").lower()
    name = text(first.get("name"), 200) or ""
    params = _gws_parameters(events)

    target_user = None
    for key in _GWS_TARGET_USER:
        target_user = text(params.get(key), 200)
        if target_user:
            break
    resource = None
    for key in _GWS_RESOURCE:
        resource = text(params.get(key), 400)
        if resource:
            break

    extra: dict[str, object] = {}
    kind = text(first.get("type"), 100)
    if kind:
        extra["type"] = kind
    names = [text(item.get("name"), 100) for item in events]
    if len(events) > 1:
        extra["events"] = ",".join(value for value in names if value)
    for key in _GWS_EXTRA:
        if key in params:
            extra[key] = params[key]
    switch = _gws_switch(params.get("NEW_VALUE"))
    if switch is not None:
        extra["NEW_VALUE"] = switch
    category = _gws_category(application, name)
    return Event(
        event_time=parse_time(ident.get("time")),
        event_category=category,
        event_type="start" if category == "authentication" else "info",
        event_action=name or None,
        event_outcome=_gws_outcome(name, params),
        event_dataset=f"google_workspace.{application}",
        event_provider="google",
        log_product="google_workspace",
        log_service=application,
        user_name=text(actor.get("email"), 200),
        user_id=text(actor.get("profileId"), 100),
        user_email=text(actor.get("email"), 200),
        target_user_name=target_user,
        target_resource=resource,
        source_ip=ip(record.get("ipAddress")),
        cloud_provider="google",
        cloud_account_id=text(ident.get("customerId"), 60),
        cloud_service=application,
        extra=dumps(extra),
    )


# Google Cloud audit logs -------------------------------------------------------------


_GCP_AUDIT_TYPE = "type.googleapis.com/google.cloud.audit.AuditLog"


def _is_gcp_audit(record: dict[str, Any]) -> bool:
    payload = record.get("protoPayload")
    return isinstance(payload, dict) and payload.get("@type") == _GCP_AUDIT_TYPE and "methodName" in payload


# Roles that let the holder change who can do what, read every secret, or act as any
# service account. Adding one is a privilege change; other role grants are routine.
_GCP_PRIVILEGED_ROLES = frozenset(
    {
        "roles/owner",
        "roles/editor",
        "roles/iam.securityAdmin",
        "roles/iam.serviceAccountAdmin",
        "roles/iam.serviceAccountKeyAdmin",
        "roles/iam.serviceAccountTokenCreator",
        "roles/iam.serviceAccountUser",
        "roles/iam.workloadIdentityPoolAdmin",
        "roles/iam.roleAdmin",
        "roles/iam.organizationRoleAdmin",
        "roles/resourcemanager.organizationAdmin",
        "roles/resourcemanager.projectIamAdmin",
        "roles/resourcemanager.folderAdmin",
        "roles/secretmanager.admin",
        "roles/secretmanager.secretAccessor",
        "roles/cloudfunctions.admin",
        "roles/compute.admin",
        "roles/container.admin",
        "roles/storage.admin",
    }
)
_GCP_ROLES_MAX = 20


def _gcp_added_roles(payload: dict[str, Any]) -> list[str]:
    """Roles added by an IAM policy change, from the policy delta audit logs record."""
    delta = _obj(_obj(payload.get("serviceData")).get("policyDelta"))
    if not delta:
        delta = _obj(_obj(payload.get("metadata")).get("datasetChange"))
    changes = delta.get("bindingDeltas")
    if not isinstance(changes, list):
        return []
    roles: list[str] = []
    for change in changes[:200]:
        if not isinstance(change, dict) or str(change.get("action", "")).upper() != "ADD":
            continue
        role = text(change.get("role"), 120)
        if role and role not in roles:
            roles.append(role)
        if len(roles) >= _GCP_ROLES_MAX:
            break
    return roles


_GCP_PERMISSIONS_MAX = 20
# Workspace's own audit logs, when routed to Cloud Logging, arrive as audit log entries
# from these services, with the Reports API event inside protoPayload.metadata.
_GCP_WORKSPACE_SERVICES = frozenset({"admin.googleapis.com", "login.googleapis.com"})


def _gcp_permissions(payload: dict[str, Any], extra: dict[str, object]) -> None:
    """The permissions IAM checked for the call, and whether all were granted."""
    checks = payload.get("authorizationInfo")
    if not isinstance(checks, list):
        return
    permissions: list[str] = []
    granted = True
    for check in checks[:200]:
        if not isinstance(check, dict):
            continue
        permission = text(check.get("permission"), 200)
        if not permission:
            continue
        if permission not in permissions and len(permissions) < _GCP_PERMISSIONS_MAX:
            permissions.append(permission)
        granted = granted and check.get("granted") is True
    if permissions:
        extra["permissions"] = permissions
        extra["permissionsGranted"] = "true" if granted else "false"


def _gcp_workspace_event(payload: dict[str, Any], extra: dict[str, object]) -> None:
    """The Workspace event name and setting from a Workspace audit entry in Cloud Logging."""
    events = _obj(payload.get("metadata")).get("event")
    if not isinstance(events, list):
        return
    first = next((item for item in events[:20] if isinstance(item, dict)), None)
    if first is None:
        return
    name = text(first.get("eventName"), 200)
    if name:
        extra["eventName"] = name
    parameters = first.get("parameter")
    if not isinstance(parameters, list):
        return
    for param in parameters[:200]:
        if not isinstance(param, dict):
            continue
        key = param.get("name")
        value = param.get("value", param.get("boolValue"))
        if key == "SETTING_NAME" and "SETTING_NAME" not in extra:
            setting = text(value, 400)
            if setting:
                extra["SETTING_NAME"] = setting
        elif key == "NEW_VALUE" and "NEW_VALUE" not in extra:
            switch = _gws_switch(value)
            if switch is not None:
                extra["NEW_VALUE"] = switch


def _gcp_category(service: str, method: str) -> str:
    if service in {"iam.googleapis.com", "iamcredentials.googleapis.com", "cloudresourcemanager.googleapis.com"}:
        return "iam"
    if service == "login.googleapis.com" or method.endswith(".Login"):
        return "authentication"
    return "cloud"


def _gcp_audit(record: dict[str, Any]) -> Event:
    payload = _obj(record.get("protoPayload"))
    auth = _obj(payload.get("authenticationInfo"))
    request_meta = _obj(payload.get("requestMetadata"))
    status = _obj(payload.get("status"))
    labels = _obj(_obj(record.get("resource")).get("labels"))
    service = text(payload.get("serviceName"), 200) or ""
    method = text(payload.get("methodName"), 300) or ""
    code = status.get("code")
    failed = isinstance(code, int) and not isinstance(code, bool) and code != 0
    log_name = text(record.get("logName"), 300) or ""
    # logName ends with cloudaudit.googleapis.com%2Factivity (or data_access, system_event,
    # policy); the kind tells admin changes from data reads.
    kind = unquote(log_name).rsplit("/", 1)[-1] if log_name else ""

    extra: dict[str, object] = {}
    for key, value in (
        ("logKind", kind),
        ("severity", record.get("severity")),
        ("statusCode", code if failed else None),
        ("statusMessage", status.get("message") if failed else None),
        ("principalSubject", auth.get("principalSubject")),
        ("resourceType", _obj(record.get("resource")).get("type")),
    ):
        kept = _scalar(value)
        if kept is not None:
            extra[key] = kept
    roles = _gcp_added_roles(payload)
    if roles:
        extra["addedRoles"] = ",".join(roles)
        extra["privilegedRoleAdded"] = any(role in _GCP_PRIVILEGED_ROLES for role in roles)
    _gcp_permissions(payload, extra)
    if service in _GCP_WORKSPACE_SERVICES:
        _gcp_workspace_event(payload, extra)
    delegation = auth.get("serviceAccountDelegationInfo")
    if isinstance(delegation, list) and delegation:
        extra["delegated"] = True

    # The key a service account signed in with ties its calls together, like an AWS
    # access key; it is stored as a fingerprint only.
    key_name = text(auth.get("serviceAccountKeyName"), 400)
    category = _gcp_category(service, method)
    return Event(
        event_time=parse_time(record.get("timestamp") or record.get("receiveTimestamp")),
        event_category=category,
        event_type="start" if category == "authentication" else "info",
        event_action=method or None,
        event_outcome="failure" if failed else "success",
        event_dataset="gcp.audit",
        event_provider="gcp",
        log_product="gcp",
        log_service="audit",
        event_code=str(code) if failed else None,
        message=text(status.get("message"), 500) if failed else None,
        user_name=text(auth.get("principalEmail"), 200),
        user_email=text(auth.get("principalEmail"), 200),
        target_resource=text(payload.get("resourceName"), 400),
        source_ip=ip(request_meta.get("callerIp")),
        user_agent=text(request_meta.get("callerSuppliedUserAgent"), 800),
        token_hash=fingerprint(key_name) if key_name else None,
        cloud_provider="gcp",
        cloud_account_id=text(labels.get("project_id"), 100),
        cloud_region=text(labels.get("location") or labels.get("region") or labels.get("zone"), 60),
        cloud_service=service or None,
        extra=dumps(extra),
    )


# Kubernetes API server audit -----------------------------------------------------------


def _is_k8s_audit(record: dict[str, Any]) -> bool:
    api = record.get("apiVersion")
    return isinstance(api, str) and api.startswith("audit.k8s.io/") and record.get("kind") == "Event"


# Object references are Kubernetes names: DNS labels and subdomains, and API group names.
_K8S_NAME = re.compile(r"[A-Za-z0-9._-]{1,253}")
_K8S_DECISION = re.compile(r"[a-z]{1,20}")
_K8S_CAPABILITY = re.compile(r"[A-Za-z_]{1,40}")
_K8S_HOST_PATH = re.compile(r"/[A-Za-z0-9._/@:+-]{0,250}")
_K8S_LIST_MAX = 20
_K8S_READ_VERBS = {"get", "list", "watch"}
_K8S_REF_KEYS = (
    ("resource", "k8sResource"),
    ("subresource", "k8sSubresource"),
    ("namespace", "k8sNamespace"),
    ("apiGroup", "k8sApiGroup"),
)


def _k8s_pod_specs(request: dict[str, Any]) -> list[dict[str, Any]]:
    """The pod specs in a request: a pod's own, or the template of a workload that makes pods."""
    spec = _obj(request.get("spec"))
    specs = [spec]
    template = _obj(_obj(spec.get("template")).get("spec"))
    if template:
        specs.append(template)
    # A CronJob nests its pod template one level further down, inside its job template.
    job = _obj(_obj(_obj(spec.get("jobTemplate")).get("spec")).get("template")).get("spec")
    if isinstance(job, dict):
        specs.append(job)
    return specs


def _k8s_request_values(request: object) -> dict[str, list[str]]:
    """Host paths mounted and capabilities added by the pods a request creates.

    Only these are read from the request body. Container environments, commands and
    config data can hold secrets and are never stored.
    """
    found: dict[str, list[str]] = {"hostPaths": [], "capabilities": []}
    if not isinstance(request, dict):
        return found
    for spec in _k8s_pod_specs(request):
        volumes = spec.get("volumes")
        for volume in volumes[:_K8S_LIST_MAX] if isinstance(volumes, list) else []:
            path = _obj(_obj(volume).get("hostPath")).get("path")
            if isinstance(path, str) and _K8S_HOST_PATH.fullmatch(path):
                found["hostPaths"].append(path)
        for key in ("containers", "initContainers", "ephemeralContainers"):
            containers = spec.get(key)
            for container in containers[:_K8S_LIST_MAX] if isinstance(containers, list) else []:
                added = _obj(_obj(_obj(container).get("securityContext")).get("capabilities")).get("add")
                for name in added[:_K8S_LIST_MAX] if isinstance(added, list) else []:
                    if isinstance(name, str) and _K8S_CAPABILITY.fullmatch(name):
                        found["capabilities"].append(name)
    return {key: list(dict.fromkeys(values))[:_K8S_LIST_MAX] for key, values in found.items()}


def k8s_audit_extra(audit: dict[str, Any]) -> dict[str, object]:
    """Fields of a Kubernetes audit event that community Sigma rules check, from the API
    server's own JSON or Elastic's kubernetes.audit object."""
    extra: dict[str, object] = {}
    ref = _obj(audit.get("objectRef"))
    for key, name in _K8S_REF_KEYS:
        value = ref.get(key)
        if isinstance(value, str) and _K8S_NAME.fullmatch(value):
            extra[name] = value
    annotations = _obj(audit.get("annotations"))
    # Elastic writes the dots of annotation keys as underscores.
    decision = annotations.get("authorization.k8s.io/decision", annotations.get("authorization_k8s_io/decision"))
    if isinstance(decision, str) and _K8S_DECISION.fullmatch(decision):
        extra["decision"] = decision
    for key, values in _k8s_request_values(audit.get("requestObject")).items():
        if values:
            extra[key] = values
    return extra


def k8s_target(audit: dict[str, Any]) -> str | None:
    ref = _obj(audit.get("objectRef"))
    parts = [text(ref.get(key), 253) or "" for key in ("namespace", "resource", "name")]
    return "/".join(part for part in parts if part) or None


def _k8s_audit(record: dict[str, Any]) -> Event:
    verb = text(record.get("verb"), 40)
    user = _obj(record.get("user"))
    sources = record.get("sourceIPs")
    status = _obj(record.get("responseStatus")).get("code")
    # Only an HTTP status fits the column; anything else in the field is dropped.
    code = status if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 999 else None
    extra = k8s_audit_extra(record)
    outcome = "unknown"
    if code is not None:
        outcome = "success" if code < 400 else "failure"
    if extra.get("decision") == "forbid":
        outcome = "failure"
    return Event(
        event_time=parse_time(record.get("stageTimestamp") or record.get("requestReceivedTimestamp")),
        event_kind="event",
        event_category="iam",
        event_type="access" if verb in _K8S_READ_VERBS else "change",
        event_action=verb,
        event_outcome=outcome,
        event_dataset="k8s.audit",
        event_provider="kubernetes",
        log_product="k8s",
        log_service="audit",
        user_name=text(user.get("username"), 200),
        source_ip=ip(sources[0]) if isinstance(sources, list) and sources else None,
        user_agent=text(record.get("userAgent"), 800),
        url_path=text(record.get("requestURI"), 1500),
        http_status=code,
        target_resource=k8s_target(record),
        session_id=text(record.get("auditID"), 100),
        extra=dumps(extra),
    )


# GitHub audit log ---------------------------------------------------------------------


# Audit actions are dotted lower-case names, such as repo.destroy or org.add_member.
_GITHUB_ACTION = re.compile(r"[a-z0-9_]{1,80}(?:\.[a-z0-9_]{1,80}){1,4}")
# Account, organization, enterprise and repository names (owner/name for a repository).
_GITHUB_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}(?:/[A-Za-z0-9._-]{1,100})?")
_GITHUB_WORD = re.compile(r"[a-z_]{1,40}")
# Names kept in extra; tokens, hashed tokens, token scopes and settings values are not.
_GITHUB_NAME_KEYS = ("org", "business", "repo", "user", "team")
_GITHUB_WORD_KEYS = ("operation_type", "visibility")


def _is_github_audit(record: dict[str, Any]) -> bool:
    action = record.get("action")
    return (
        isinstance(action, str)
        and "_document_id" in record
        and ("actor" in record or "created_at" in record)
        and _GITHUB_ACTION.fullmatch(action) is not None
    )


def github_audit_extra(record: dict[str, Any]) -> dict[str, object]:
    """Names and kinds from a GitHub audit event, from GitHub's own JSON or Elastic's
    github object. Values that are not plain names are dropped."""
    extra: dict[str, object] = {}
    for key in _GITHUB_NAME_KEYS:
        value = record.get(key)
        if isinstance(value, str) and _GITHUB_NAME.fullmatch(value):
            extra[key] = value
    for key in _GITHUB_WORD_KEYS:
        value = record.get(key)
        if isinstance(value, str) and _GITHUB_WORD.fullmatch(value):
            extra[key] = value
    return extra


def _github_audit(record: dict[str, Any]) -> Event:
    action = str(record.get("action"))
    extra = github_audit_extra(record)
    category = action.split(".", 1)[0]
    actor = record.get("actor")
    target = extra.get("repo") or extra.get("team") or extra.get("user") or extra.get("org") or extra.get("business")
    return Event(
        event_time=parse_time(record.get("@timestamp") or record.get("created_at")),
        event_kind="event",
        event_category="iam",
        event_type="change",
        event_action=action,
        event_outcome="unknown",
        event_dataset="github.audit",
        event_provider="github",
        log_product="github",
        log_service="audit",
        user_name=text(actor, 100) if isinstance(actor, str) and _GITHUB_NAME.fullmatch(actor) else None,
        source_ip=ip(record.get("actor_ip")),
        user_agent=text(record.get("user_agent"), 800),
        target_resource=str(target) if target else None,
        cloud_service=category,
        session_id=text(record.get("_document_id"), 100),
        extra=dumps(extra),
    )


# Atlassian Data Center audit log ------------------------------------------------------


# Bitbucket, Jira and Confluence Data Center share one audit framework, and an event does
# not say which product wrote it, so every such log is read as Atlassian's.
_ATLASSIAN_LABEL = re.compile(r"[A-Za-z0-9 ()/:&,._-]{1,120}")
_ATLASSIAN_WORD = re.compile(r"[A-Za-z_]{1,40}")
_ATLASSIAN_OBJECTS_MAX = 10


def _atlassian_type(record: dict[str, Any]) -> dict[str, Any]:
    # The log file writes auditType; the audit REST API writes the same object as type.
    for key in ("auditType", "type"):
        kind = record.get(key)
        if isinstance(kind, dict) and isinstance(kind.get("category"), str) and isinstance(kind.get("action"), str):
            return kind
    return {}


def _is_atlassian_audit(record: dict[str, Any]) -> bool:
    return bool(_atlassian_type(record)) and isinstance(record.get("author"), dict) and "timestamp" in record


def _atlassian_time(value: object) -> object:
    if isinstance(value, dict):
        return value.get("epochSecond")
    return value


def _atlassian_audit(record: dict[str, Any]) -> Event:
    kind = _atlassian_type(record)
    extra: dict[str, object] = {}
    for key in ("category", "action", "area", "level"):
        value = kind.get(key)
        if isinstance(value, str) and _ATLASSIAN_LABEL.fullmatch(value):
            extra[key] = value
    method = record.get("method")
    if isinstance(method, str) and _ATLASSIAN_WORD.fullmatch(method):
        extra["method"] = method
    author = _obj(record.get("author"))
    author_type = author.get("type")
    if isinstance(author_type, str) and _ATLASSIAN_WORD.fullmatch(author_type):
        extra["authorType"] = author_type
    # Affected objects are named projects, repositories and users. Changed values and extra
    # attributes can carry settings and are not kept.
    objects = record.get("affectedObjects")
    names: list[str] = []
    for item in objects[:_ATLASSIAN_OBJECTS_MAX] if isinstance(objects, list) else []:
        item_type = _obj(item).get("type")
        name = _obj(item).get("name")
        if isinstance(item_type, str) and isinstance(name, str) and _ATLASSIAN_WORD.fullmatch(item_type):
            if _ATLASSIAN_LABEL.fullmatch(name):
                names.append(f"{item_type}:{name}")
    if names:
        extra["affectedObjects"] = names
    action = extra.get("action")
    return Event(
        event_time=parse_time(_atlassian_time(record.get("timestamp"))),
        event_kind="event",
        event_category="iam",
        event_type="change",
        event_action=str(action) if action else None,
        event_outcome="unknown",
        event_dataset="atlassian.audit",
        event_provider="atlassian",
        log_product="atlassian",
        log_service="audit",
        user_name=text(author.get("name"), 200),
        source_ip=ip(record.get("source")),
        target_resource=names[0].split(":", 1)[1] if names else None,
        extra=dumps(extra),
    )


# OpenCanary honeypot ------------------------------------------------------------------


# OpenCanary's log types, as its logger numbers them. Unknown types keep their number.
_OPENCANARY_TYPES = {
    1000: "canary started",
    1001: "canary message",
    2000: "ftp login attempt",
    3000: "http get",
    3001: "http post login attempt",
    4000: "ssh new connection",
    4001: "ssh remote version sent",
    4002: "ssh login attempt",
    5000: "smb file open",
    5001: "port syn scan",
    5002: "nmap os scan",
    5003: "nmap null scan",
    5004: "nmap xmas scan",
    5005: "nmap fin scan",
    6001: "telnet login attempt",
    7001: "http proxy login attempt",
    8001: "mysql login attempt",
    9001: "mssql login sql auth",
    9002: "mssql login windows auth",
    10001: "tftp request",
    11001: "ntp monlist request",
    12001: "vnc connection attempt",
    13001: "snmp command",
    14001: "rdp connection attempt",
    15001: "sip request",
    16001: "git clone request",
    17001: "redis command",
}
_OPENCANARY_NODE = re.compile(r"[A-Za-z0-9._-]{1,100}")


def _is_opencanary(record: dict[str, Any]) -> bool:
    logtype = record.get("logtype")
    return (
        isinstance(logtype, int)
        and not isinstance(logtype, bool)
        and "src_host" in record
        and "node_id" in record
        and ("utc_time" in record or "local_time" in record)
    )


def _port_number(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 65535:
        return value
    return None


def opencanary_code(value: object) -> str | None:
    """The log type as text, when it is a plausible OpenCanary log type."""
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 6:
        value = int(value)
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 1_000_000:
        return str(value)
    return None


def _opencanary(record: dict[str, Any]) -> Event:
    logtype = record.get("logtype")
    code = opencanary_code(logtype)
    action = _OPENCANARY_TYPES.get(logtype) if isinstance(logtype, int) else None
    node = record.get("node_id")
    extra: dict[str, object] = {}
    logdata = _obj(record.get("logdata"))
    # Attackers type passwords into the honeypot; PASSWORD and every other logdata value
    # except the user name are not kept. honeycred marks a planted credential being used.
    user = text(logdata.get("USERNAME"), 100)
    if user:
        extra["username"] = user
    if isinstance(record.get("honeycred"), bool):
        extra["honeycred"] = record["honeycred"]
    return Event(
        event_time=parse_time(record.get("utc_time") or record.get("local_time")),
        event_kind="alert",
        event_category="network",
        event_type="connection",
        event_action=action or (f"logtype {code}" if code else None),
        event_outcome="unknown",
        event_code=code,
        event_dataset="opencanary.events",
        event_provider="opencanary",
        log_product="opencanary",
        log_service="events",
        source_ip=ip(record.get("src_host")),
        source_port=_port_number(record.get("src_port")),
        destination_ip=ip(record.get("dst_host")),
        destination_port=_port_number(record.get("dst_port")),
        host_name=node if isinstance(node, str) and _OPENCANARY_NODE.fullmatch(node) else None,
        extra=dumps(extra),
    )
