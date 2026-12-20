"""Map source records onto the Huntwright event model.

Field selection is driven by the record and the file name, so an export from another
tenant works without a dataset-specific parser. Unknown shapes still produce an event
when a timestamp or an action is present.
"""

from __future__ import annotations

import re
from datetime import UTC
from pathlib import Path
from typing import Any

from huntwright.files import dataset_name
from huntwright.ingest.agent import agent_events
from huntwright.ingest.applog import APPLOG_KEY, applog_event, json_entry
from huntwright.ingest.auditd import AUDITD_KEY, auditd_event
from huntwright.ingest.capolicy import policy_weakening
from huntwright.ingest.elastic_auditd import audit_records, is_elastic_audit
from huntwright.ingest.fields import as_obj as _as_obj
from huntwright.ingest.fields import ip as _ip
from huntwright.ingest.fields import text as _text
from huntwright.ingest.read import parse_event_xml
from huntwright.ingest.saas import github_audit_extra, k8s_audit_extra, k8s_target, opencanary_code, saas_event
from huntwright.ingest.syslog import MESSAGE_CHARS, SYSLOG_KEY, split_tag, syslog_event
from huntwright.jsonutil import dumps, loads
from huntwright.models import COMMAND_LINE_LIMIT, EXTRA_VALUE_LIMIT, Event
from huntwright.schema import SIGMA_EXTRA_FIELDS, positional_fields, windows_service
from huntwright.timeutil import parse_time

Kind = tuple[str, str, str, str]  # provider, product, service, category

_SENTINEL: dict[str, Kind] = {
    "signinlogs": ("sentinel", "entra", "signinlogs", "authentication"),
    "aadnoninteractiveusersigninlogs": ("sentinel", "entra", "signinlogs", "authentication"),
    "aadmanagedidentitysigninlogs": ("sentinel", "entra", "signinlogs", "authentication"),
    "aadserviceprincipalsigninlogs": ("sentinel", "entra", "signinlogs", "authentication"),
    "auditlogs": ("sentinel", "entra", "auditlogs", "iam"),
    "aadprovisioninglogs": ("sentinel", "entra", "auditlogs", "iam"),
    "aadriskyusers": ("sentinel", "entra", "signinlogs", "iam"),
    # Identity Protection risk detections, under Sigma's service name for them.
    "aaduserriskevents": ("sentinel", "entra", "riskdetection", "iam"),
    "microsoftgraphactivitylogs": ("sentinel", "azure", "graph", "cloud"),
    "azureactivity": ("sentinel", "azure", "activitylogs", "cloud"),
    "operation": ("sentinel", "azure", "activitylogs", "cloud"),
    "agwaccesslogs": ("sentinel", "web", "applicationgateway", "web"),
    "agwfirewalllogs": ("sentinel", "web", "applicationgateway", "web"),
    "azurediagnostics": ("sentinel", "azure", "diagnostics", "cloud"),
    "w3ciislog": ("sentinel", "web", "iis", "web"),
    "securityevent": ("sentinel", "windows", "security", "host"),
    "event": ("sentinel", "windows", "event", "host"),
    "syslog": ("sentinel", "linux", "syslog", "host"),
    "pstranscript_cl": ("sentinel", "windows", "powershell", "process"),
    "officeactivity": ("sentinel", "m365", "officeactivity", "iam"),
    "asimdnsactivitylogs": ("sentinel", "network", "dns", "network"),
    "dnsquerylogs": ("sentinel", "network", "dns", "network"),
    "ntanetanalytics": ("sentinel", "network", "flow", "network"),
    "ntaipdetails": ("sentinel", "network", "flow", "network"),
    "storagebloblogs": ("sentinel", "azure", "storage", "cloud"),
    "azuremetrics": ("sentinel", "azure", "metrics", "metric"),
    "heartbeat": ("sentinel", "azure", "heartbeat", "metric"),
    "usage": ("sentinel", "azure", "metrics", "metric"),
}

_DEFENDER: dict[str, tuple[str, str, str]] = {
    "deviceprocessevents": ("windows", "process", "process"),
    "devicelogonevents": ("windows", "security", "authentication"),
    "devicenetworkevents": ("windows", "network", "network"),
    "devicefileevents": ("windows", "file", "file"),
    "deviceimageloadevents": ("windows", "process", "process"),
    "deviceregistryevents": ("windows", "registry", "configuration"),
    "deviceevents": ("windows", "process", "process"),
    "cloudappevents": ("azure", "cloudapp", "cloud"),
    "identitylogonevents": ("entra", "signinlogs", "authentication"),
    "identitydirectoryevents": ("entra", "auditlogs", "iam"),
    "identityqueryevents": ("entra", "auditlogs", "iam"),
    "graphapiauditevents": ("azure", "graph", "cloud"),
    "entraidsigninevents": ("entra", "signinlogs", "authentication"),
    "aadsignineventsbeta": ("entra", "signinlogs", "authentication"),
    "entraidspnsigninevents": ("entra", "signinlogs", "authentication"),
    "aadspnsignineventsbeta": ("entra", "signinlogs", "authentication"),
    "emailevents": ("m365", "email", "email"),
    "emailurlinfo": ("m365", "email", "email"),
    "emailattachmentinfo": ("m365", "email", "email"),
    "behaviorinfo": ("defender", "alert", "alert"),
    "alertinfo": ("defender", "alert", "alert"),
}

_IP_KEYS = (
    "IPAddress",
    "IpAddress",
    "ipAddress",
    "CallerIpAddress",
    "ClientIP",
    "ClientIp",
    "clientIp",
    "clientIP",
    "cIP",
    "RemoteIP",
    "SrcIpAddr",
    "SrcIp",
    "SourceIp",
    "clientIP_s",
    "cIP_s",
    "ClientIp_s",
    "FromIP",
)
_USER_KEYS = (
    "UserPrincipalName",
    "userPrincipalName",
    "AccountUpn",
    "UserId",
    "userId",
    "AccountName",
    "Account",
    "Identity",
    "Caller",
    "TargetUserName",
    "SubjectUserName",
    "InitiatedBy",
)
_TIME_KEYS = (
    "TimeGenerated",
    "Timestamp",
    "createdDateTime",
    "activityDateTime",
    "CreationDate",
    "CreationTime",
    "Received",
    "eventTimestamp",
    "time",
    "Time",
    # Sysmon's own event time. A collector's @timestamp is when the record arrived.
    "UtcTime",
    "@timestamp",
)


def normalize(record: dict[str, Any], path: Path, line_no: int) -> Event | None:
    events = normalize_events(record, path, line_no)
    return events[0] if events else None


def normalize_events(record: dict[str, Any], path: Path, line_no: int) -> list[Event]:
    """The events in one record. Most records hold one; an Elastic audit document holds
    one for each audit record in it."""
    if not isinstance(record, dict):
        return []
    audit = record.get(AUDITD_KEY)
    if isinstance(audit, dict):
        event = auditd_event(audit)
        if event is None or event.event_time is None:
            return []
        return [event.seal(str(path), line_no)]
    entry = record.get(APPLOG_KEY)
    if isinstance(entry, dict):
        logged = applog_event(entry)
        return [logged.seal(str(path), line_no)] if logged is not None else []
    line = record.get(SYSLOG_KEY)
    if isinstance(line, dict):
        message = syslog_event(line)
        return [message.seal(str(path), line_no)] if message is not None else []
    # Elasticsearch search hits wrap the ECS document. A field named _source without
    # hit metadata is left alone.
    source = record.get("_source")
    if isinstance(source, dict) and ("_index" in record or "_id" in record):
        record = source
    merged = _unwrap_syslog_sysmon(_unwrap_diagnostic(_unwrap_audit(record)))
    collected = _collected_syslog(merged)
    if collected is not None:
        return [collected.seal(str(path), line_no)]
    agent = agent_events(merged)
    if agent is not None:
        return [event.seal(str(path), line_no) for event in agent if event.event_time is not None]
    if _is_elastic(merged, path) and is_elastic_audit(merged):
        audits = _elastic_audit_events(merged, path)
        if audits:
            return [event.seal(str(path), line_no) for event in audits]
    event = saas_event(merged)
    if event is None:
        entry = json_entry(merged)
        if entry is not None:
            logged = applog_event(entry)
            return [logged.seal(str(path), line_no)] if logged is not None else []
        event = _from_elastic(merged, path) if _is_elastic(merged, path) else _from_microsoft(merged, path)
    if event is None:
        return []
    if event.event_time is None and not event.event_action:
        return []
    return [event.seal(str(path), line_no)]


def _elastic_audit_events(record: dict[str, Any], path: Path) -> list[Event]:
    """An Elastic audit document's records as the audit log reader stores them, so the
    auditd rules read the same field names from either source."""
    dataset = str(_ecs(record, "event.dataset") or _ecs(record, "data_stream.dataset") or dataset_name(path))
    host = _text(_ecs(record, "host.name")) or _text(_ecs(record, "host.hostname"))
    host_id = _text(_ecs(record, "host.id"))
    events: list[Event] = []
    for audit in audit_records(record):
        event = auditd_event(audit)
        if event is None or event.event_time is None:
            continue
        event.event_dataset = dataset
        event.event_provider = "elastic"
        event.host_name = event.host_name or host
        event.host_id = event.host_id or host_id
        events.append(event)
    return events


def _unwrap_audit(record: dict[str, Any]) -> dict[str, Any]:
    audit = _as_obj(record.get("AuditData"))
    if isinstance(audit, dict):
        merged = dict(record)
        for key, value in audit.items():
            merged.setdefault(key, value)
        return merged
    return record


_SYSLOG_COLLECTOR_KEYS = frozenset({"SyslogMessage", "ProcessName", "ProcessID"})


def _collected_syslog(record: dict[str, Any]) -> Event | None:
    """A syslog message that Sentinel's Syslog table (the Azure Monitor and Log Analytics
    agents) collected, read the way a syslog file's line is, so sign-ins, sudo and
    account changes get the same fields from either source.

    The agents keep the program and process id beside the message; when the program is
    missing, the message may still start with its "program[pid]:" tag. A record with no
    readable time is left to the general reader.
    """
    message = record.get("SyslogMessage")
    if not isinstance(message, str):
        return None
    view = _View(record)
    if view.get("ProcessName", "Facility", "SeverityLevel", "HostName", "Computer") is None:
        return None
    when = parse_time(view.get(*_TIME_KEYS, "EventTime"))
    if when is None:
        return None
    program = _text(view.get("ProcessName"), 64) or ""
    pid = _text(view.get("ProcessID", "ProcessId"), 10)
    text = message.strip()
    if not program:
        tagged = split_tag(text)
        if tagged is not None:
            program, pid, text = tagged
    event = syslog_event(
        {
            "time": when.replace(tzinfo=UTC),
            "host": _text(view.get("Computer", "HostName"), 255),
            "program": program,
            "pid": pid,
            "message": text[:MESSAGE_CHARS],
            "facility": _text(view.get("Facility"), 40),
            "severity": _text(view.get("SeverityLevel"), 40),
        }
    )
    if event is None:
        return None
    event.event_provider = "sentinel"
    return event


def _unwrap_syslog_sysmon(record: dict[str, Any]) -> dict[str, Any]:
    """Read the event inside a Sysmon for Linux syslog record.

    Sysmon for Linux writes each event as event XML to syslog, so Sentinel's Syslog
    table (and other syslog collectors) hold it as the message of a record from the
    sysmon process. The XML's own fields replace the collector's. The message is dropped
    once read, since the event's fields carry all of it, and so are the collector's
    ProcessName and ProcessID, which name the sysmon daemon rather than the process the
    event is about.
    """
    message = record.get("SyslogMessage")
    if not isinstance(message, str) or str(record.get("ProcessName") or "").lower() != "sysmon":
        return record
    raw = message.strip()
    if not raw.startswith("<Event") or "Linux-Sysmon" not in raw:
        return record
    event = parse_event_xml(raw.encode("utf-8", "replace"))
    if event is None:
        return record
    merged = {key: value for key, value in record.items() if key not in _SYSLOG_COLLECTOR_KEYS}
    for key, value in event.items():
        if value not in (None, ""):
            merged[key] = value
    return merged


def _is_linux_sysmon(view: _View) -> bool:
    provider = str(view.get("Provider") or "").strip().lower()
    channel = str(view.get("Channel") or "").strip().lower()
    return provider == "linux-sysmon" or channel.startswith("linux-sysmon")


# Azure Monitor diagnostic settings (storage account or Event Hub) wrap Entra and Graph
# logs as {"time", "category", "properties": {...}}. The category names the table.
_DIAGNOSTIC_TABLES = {
    "signinlogs": "SigninLogs",
    "noninteractiveusersigninlogs": "AADNonInteractiveUserSignInLogs",
    "serviceprincipalsigninlogs": "AADServicePrincipalSignInLogs",
    "managedidentitysigninlogs": "AADManagedIdentitySignInLogs",
    "auditlogs": "AuditLogs",
    "provisioninglogs": "AADProvisioningLogs",
    "riskyusers": "AADRiskyUsers",
    "userriskevents": "AADUserRiskEvents",
    "microsoftgraphactivitylogs": "MicrosoftGraphActivityLogs",
}
_DIAGNOSTIC_TABLE_KEY = "_huntwright_table"
_DIAGNOSTIC_TABLE_NAMES = frozenset(_DIAGNOSTIC_TABLES.values())


def _unwrap_diagnostic(record: dict[str, Any]) -> dict[str, Any]:
    properties = record.get("properties")
    category = record.get("category")
    if not isinstance(properties, dict) or not isinstance(category, str) or "time" not in record:
        return record
    table = _DIAGNOSTIC_TABLES.get(category.lower())
    if table is None:
        return record
    # Properties hold the table columns. The envelope only fills gaps, so a nested
    # category (UserManagement) or location object is not replaced by the wrapper's.
    # Its identity field is a display name, not the account, so it is left out.
    merged = {key: value for key, value in properties.items()}
    for key, value in record.items():
        if key not in {"properties", "identity"}:
            merged.setdefault(key, value)
    # Entra writes one record per MFA attempt inside a sign-in, all with the sign-in's
    # createdDateTime. The envelope time is when each attempt was logged, which is what
    # Log Analytics stores as TimeGenerated, so retries stay distinct events.
    merged["TimeGenerated"] = record["time"]
    merged[_DIAGNOSTIC_TABLE_KEY] = table
    return merged


def _is_flat_windows(record: dict[str, Any]) -> bool:
    """A Windows event with its EventData fields at the top level beside EventID and Channel.

    NXLog, Windows Event Forwarding exports and the OTRF security datasets write this shape,
    and a Logstash hop adds @timestamp, which made it look like an Elastic document.
    """
    return (
        "EventID" in record
        and ("Channel" in record or "SourceName" in record)
        and not isinstance(record.get("event"), dict)
        and not isinstance(record.get("winlog"), dict)
    )


def _is_elastic(record: dict[str, Any], path: Path) -> bool:
    if _is_flat_windows(record):
        return False
    if "@timestamp" in record:
        return True
    name = path.name.lower()
    if name.endswith((".ndjson", ".ndjson.gz")) or name.startswith(("logs-", "metrics-")):
        return True
    return isinstance(record.get("event"), dict) and ("data_stream" in record or "@timestamp" in record)


def _from_elastic(record: dict[str, Any], path: Path) -> Event:
    dataset = str(_ecs(record, "event.dataset") or _ecs(record, "data_stream.dataset") or dataset_name(path))
    product, service, category = _elastic_kind(dataset, record)
    kind = "alert" if _elastic_is_alert(record, dataset, path) else "event"
    outcome = _text(_ecs(record, "event.outcome")) or "unknown"
    action = _text(_ecs(record, "event.action")) or _text(_ecs(record, "event.action"))
    code = _text(_ecs(record, "event.code")) or _text(_ecs(record, "winlog.event_id"))
    user = _text(_ecs(record, "user.name")) or _text(_ecs(record, "user.email"))
    message = _text(_ecs(record, "message"), 1500)
    rule = _text(_ecs(record, "kibana.alert.rule.name")) or _text(_ecs(record, "rule.name"))
    severity = _norm_severity(_text(_ecs(record, "event.severity")) or _text(_ecs(record, "kibana.alert.severity")))
    url = _text(_ecs(record, "url.original")) or _text(_ecs(record, "url.path")) or _text(_ecs(record, "url.full"))
    command = _text(_ecs(record, "process.command_line"), COMMAND_LINE_LIMIT)
    if service == "powershell" and not command:
        command = _text(_ecs(record, "powershell.file.script_block_text"), COMMAND_LINE_LIMIT)
    event = Event(
        event_time=parse_time(_ecs(record, "@timestamp")),
        event_kind=kind,
        event_category=_ecs_category(_ecs(record, "event.category")) or category,
        event_type=_text(_ecs(record, "event.type")) or "info",
        event_action=action,
        event_outcome=outcome if outcome in {"success", "failure", "unknown"} else _outcome(outcome),
        event_dataset=dataset,
        event_provider="elastic",
        log_product=product,
        log_service=service,
        event_code=code,
        message=message,
        user_name=user,
        user_id=_text(_ecs(record, "user.id")),
        user_email=_text(_ecs(record, "user.email")),
        target_user_name=_text(_ecs(record, "user.target.name")),
        target_resource=_text(_ecs(record, "group.name")) or _text(_ecs(record, "file.name")),
        source_ip=_ip(_ecs(record, "source.ip")),
        source_port=_port(_ecs(record, "source.port")),
        destination_ip=_ip(_ecs(record, "destination.ip")),
        destination_port=_port(_ecs(record, "destination.port")),
        host_name=_text(_ecs(record, "host.name")) or _text(_ecs(record, "host.hostname")),
        host_id=_text(_ecs(record, "host.id")),
        user_agent=_text(_ecs(record, "user_agent.original"), 800),
        session_id=_text(_ecs(record, "session.id") or _ecs(record, "winlog.logon.id")),
        service_name=_text(_ecs(record, "service.name")),
        cloud_provider=_text(_ecs(record, "cloud.provider"))
        or ("azure" if product in {"azure", "entra", "m365"} else None),
        cloud_account_id=_text(_ecs(record, "cloud.account.id")),
        cloud_region=_text(_ecs(record, "cloud.region")),
        cloud_service=_text(_ecs(record, "cloud.service.name")),
        url_path=url,
        http_method=_text(_ecs(record, "http.request.method") or _ecs(record, "http.method")),
        http_status=_port(_ecs(record, "http.response.status_code")),
        process_name=_text(_ecs(record, "process.name")),
        process_command_line=command,
        parent_process_name=_text(_ecs(record, "process.parent.name")),
        file_path=_text(_ecs(record, "file.path")),
        dns_question=_text(_ecs(record, "dns.question.name")),
        rule_name=rule,
        severity=severity,
        extra=_extra_elastic(record),
    )
    if event.http_status and event.event_category == "web" and event.event_outcome == "unknown":
        event.event_outcome = "success" if event.http_status < 400 else "failure"
    _elastic_file_access(event, record)
    _apply_vendor_shapes(event, record)
    return event


def _elastic_file_access(event: Event, record: dict[str, Any]) -> None:
    """Give a shipped file access event the file and the full program path.

    Sigma's file access rules leave out programs by folder (C:\\Program Files\\...),
    which process.name alone, without its folder, can never match. Shippers do not
    always copy the file into file.path, so the event's own field fills it.
    """
    kernel = event.log_service == "kernel-file"
    if event.log_product != "windows" or not (
        kernel or (event.log_service == "security" and event.event_code == "4663")
    ):
        return
    data = _ecs(record, "winlog.event_data")
    data = data if isinstance(data, dict) else {}
    if kernel:
        event.event_category = "file"
    if not event.file_path:
        event.file_path = _text(data.get("FileName" if kernel else "ObjectName"), 500)
    program = _text(_ecs(record, "process.executable")) or _text(data.get("ProcessName") or data.get("Image"))
    if program:
        event.process_name = program


def _from_microsoft(record: dict[str, Any], path: Path) -> Event:
    view = _View(record)
    # Only a name the diagnostic unwrap could have set is trusted; the key is not stripped
    # from input, so a record that carries it on its own must not pick its table.
    table = record.get(_DIAGNOSTIC_TABLE_KEY)
    dataset = table if table in _DIAGNOSTIC_TABLE_NAMES else dataset_name(path)
    provider, product, service, category = _microsoft_kind(dataset, path, view)
    when = parse_time(view.get(*_TIME_KEYS))
    if when is None and view.get("Channel", "EventLog") is not None:
        # NXLog writes the event's time only as EventTime, by default in the agent's local
        # time with no offset. Such a time is read as UTC, which is right for agents set to
        # UTC; a record that also has an @timestamp (added by a Logstash hop) keeps that.
        when = parse_time(view.get("EventTime"))
    action = _action(view)
    code = _text(
        view.get("EventID", "EventId", "ResultType", "ErrorNumber", "RecordType", "statusCode", "ResponseStatusCode")
    ) or _status_code(view)
    user = _user(view)
    target_user, target_resource = _targets(view)
    source = _ip(view.get(*_IP_KEYS) or view.get("RemoteIp", "CallerIp", "clientIp_s"))
    message = _message(view, action, target_resource)
    url = _text(
        view.get(
            "RequestUri",
            "RequestUrl",
            "requestUri_s",
            "csUriStem",
            "csUriStem_s",
            "Uri",
            "url",
            "Url",
        ),
        2000,
    )
    query = _text(view.get("csUriQuery", "csUriQuery_s", "RequestQuery", "requestQuery_s"), 1000)
    if url and query and "?" not in url:
        url = f"{url}?{query}"
    command = _text(
        view.get(
            "CommandLine",
            "ProcessCommandLine",
            "ScriptBlockText",
            "Payload",
            "Content",
            "scriptBlockText",
        ),
        COMMAND_LINE_LIMIT,
    )
    outcome = _microsoft_outcome(view, category)
    method = _text(view.get("RequestMethod", "HttpMethod", "httpMethod_s", "csMethod", "csMethod_s", "verb"))
    status = _port(
        view.get(
            "HttpStatus",
            "httpStatus_d",
            "scStatus",
            "ResponseStatusCode",
            "StatusCode",
            "statusCode",
        )
    )
    host = _text(view.get("Computer", "Hostname", "DeviceName", "HostName", "hostname_s", "Resource", "host"))
    agent = _text(
        view.get("UserAgent", "userAgent", "csUserAgent", "csUserAgent_s", "userAgent_s")
        or _extended(view, "UserAgent"),
        800,
    )
    session = _text(view.get("CorrelationId", "correlationId", "SessionId", "UniqueTokenIdentifier"))
    app = _text(view.get("AppDisplayName", "AppId", "Application", "Workload", "ResourceDisplayName"))
    cloud_account = _text(view.get("AADTenantId", "TenantId", "tenantId", "SubscriptionId"))
    event_type = "info"
    if category == "authentication":
        event_type = "start"
    elif category in {"iam", "configuration"}:
        event_type = "change"
    elif category == "web":
        event_type = "access"
    event = Event(
        event_time=when,
        event_kind="alert" if service == "alert" else "event",
        event_category=category,
        event_type=event_type,
        event_action=action,
        event_outcome=outcome,
        event_dataset=dataset,
        event_provider=provider,
        log_product=product,
        log_service=service,
        event_code=code,
        message=message,
        user_name=user,
        user_id=_text(view.get("UserId", "userId", "AccountObjectId", "ServicePrincipalId", "Sid")),
        user_email=user if user and "@" in user else _text(view.get("UserEmail", "Mail")),
        target_user_name=target_user,
        target_resource=target_resource,
        source_ip=source,
        source_port=_port(view.get("IpPort", "ClientPort", "clientPort_d", "RemotePort", "SourcePort")),
        destination_ip=_ip(view.get("DestinationIP", "DestIp", "RemoteIP", "dIP")),
        destination_port=_port(view.get("DestinationPort", "DestPort", "RemotePort")),
        host_name=host,
        user_agent=agent,
        session_id=session,
        service_name=app,
        # Records in this shape come from Microsoft's clouds, except host event logs: a
        # Windows or Linux event says nothing about where the host runs.
        cloud_provider=None if product in ("linux", "windows") else "azure",
        cloud_account_id=cloud_account,
        url_path=url,
        http_method=method.upper() if method and method.isalpha() else method,
        http_status=status,
        process_name=_text(
            view.get("ProcessName", "Process", "NewProcessName", "Image", "FileName", "InitiatingProcessFileName")
        ),
        process_command_line=command,
        parent_process_name=_text(view.get("ParentProcessName", "ParentImage", "InitiatingProcessFileName")),
        file_path=_text(view.get("FilePath", "FolderPath", "TargetFilename", "ObjectName", "OfficeObjectId")),
        dns_question=_text(view.get("QueryName", "DnsQuery", "Name")),
        severity=_norm_severity(_text(view.get("Severity", "RiskLevelDuringSignIn", "Level"))),
        extra=_extra_microsoft(view),
    )
    if category == "dns" or service == "dns":
        event.event_category = "network"
        event.log_service = "dns"
    if event.http_status and category == "web" and event.event_outcome == "unknown":
        event.event_outcome = "success" if event.http_status < 400 else "failure"
    if event.source_ip is None:
        initiated = _as_obj(view.get("InitiatedBy", "initiatedBy"))
        if isinstance(initiated, dict):
            user_obj = initiated.get("user")
            app_obj = initiated.get("app")
            actor = user_obj if isinstance(user_obj, dict) else {}
            application = app_obj if isinstance(app_obj, dict) else {}
            event.source_ip = _ip(actor.get("ipAddress") or application.get("ipAddress"))
    object_ref = _as_obj(view.get("objectRef", "ObjectRef"))
    if isinstance(object_ref, dict):
        resource = _text(object_ref.get("resource"))
        name = _text(object_ref.get("name"))
        namespace = _text(object_ref.get("namespace")) or ""
        if resource:
            event.url_path = f"/{namespace}/{resource}/{name or ''}".replace("//", "/")
            event.log_product = "k8s"
            event.log_service = "audit"
            event.event_category = "iam"
            event.event_provider = event.event_provider or "elastic"
        verb = _text(view.get("verb"))
        if verb:
            event.event_action = verb
    if (view.get("SenderAddress") or view.get("Received")) and event.event_category in {"", "other"}:
        event.event_category = "email"
        event.log_product = "m365"
        event.log_service = "messagetrace"
        if not event.event_action:
            event.event_action = _text(view.get("Status")) or "message trace"
    if event.event_category == "authentication" and _person_name(
        view.get("ServicePrincipalName", "servicePrincipalName")
    ):
        # A display name alone does not say this was a service principal.
        # The sign-in export names the principal, so later analytics can join it.
        event.event_action = "service principal sign-in"
        if not event.user_name:
            event.user_name = _person_name(view.get("ServicePrincipalName", "servicePrincipalName"))
    _windows_security(event, view)
    _rpc_firewall(event, view)
    _sysmon(event, view)
    _kernel_file(event, view)
    _activity_operation(event, view)
    return event


_WIN_LOGON = {"4624": "success", "4625": "failure", "4771": "failure", "4776": "unknown"}
_EVENTDATA_FIELD = re.compile(r'<Data Name="(?P<name>[A-Za-z]+)">(?P<value>[^<]{0,400})</Data>')
_SAN_UPN = re.compile(r"(?:^|[\s,;])(?:SAN:)?upn=(?P<upn>[^\s,;&]{1,200})", re.IGNORECASE)


def _strip_domain(name: str | None) -> str | None:
    if not name:
        return name
    return name.split("\\")[-1]


def _windows_security(event: Event, view: _View) -> None:
    """Give Windows logon, Kerberos and certificate events the fields analytics join on.

    4624/4625 are authentication, keyed on the target account and IpAddress. 4768 is a
    Kerberos ticket-granting ticket request, a sign-in to the domain controller. 4769 names
    the requesting account in TargetUserName. 4886/4887 keep Requester and the SAN inside
    EventData, which is where ESC1 shows up.
    """
    # Only Windows event ids, not Entra result codes or audit record types that share event_code.
    code = _text(view.get("EventID", "EventId")) or ""
    if code in _WIN_LOGON:
        event.event_category = "authentication"
        event.event_type = "start"
        if _WIN_LOGON[code] != "unknown":
            event.event_outcome = _WIN_LOGON[code]
        target = _strip_domain(_text(view.get("TargetUserName")))
        if target and target != "-":
            event.user_name = target
        event.source_ip = _ip(view.get("IpAddress")) or event.source_ip
    elif code == "4768":
        # A TGT request. A failed one (0x6 unknown account, 0x12 disabled, 0x18 wrong
        # password where 4771 is not audited) is a failed sign-in for spray analytics.
        event.event_category = "authentication"
        event.event_type = "start"
        event.event_action = "kerberos authentication ticket requested"
        account = _strip_domain(_text(view.get("TargetUserName")))
        if account and account != "-":
            event.user_name = account.split("@")[0]
        event.source_ip = _ip(view.get("IpAddress")) or event.source_ip
        status = (_text(view.get("Status")) or "").lower()
        event.event_outcome = "success" if status in {"0x0", "0"} else "failure" if status else event.event_outcome
    elif code == "4769":
        event.event_category = "authentication"
        event.event_action = "kerberos service ticket requested"
        requester = _text(view.get("TargetUserName"))
        if requester:
            event.user_name = requester.split("@")[0]
        event.service_name = _text(view.get("ServiceName")) or event.service_name
        status = (_text(view.get("Status")) or "").lower()
        event.event_outcome = "success" if status in {"0x0", "0"} else "failure" if status else event.event_outcome
    elif code in {"4886", "4887"}:
        raw = _text(view.get("EventData"), 4000) or ""
        fields = {m.group("name"): m.group("value") for m in _EVENTDATA_FIELD.finditer(raw)}
        requester = _strip_domain(fields.get("Requester") or _text(view.get("Requester")))
        if requester:
            event.user_name = requester
        attributes = fields.get("Attributes") or _text(view.get("Attributes")) or ""
        san = _SAN_UPN.search(attributes)
        if san:
            event.target_user_name = san.group("upn").split("@")[0]
            event.target_resource = attributes[:300]


def _rpc_firewall(event: Event, view: _View) -> None:
    """Give an RPC Firewall call (RPCFW channel, event 3) its client, server and caller.

    The firewall logs the caller's address and the authenticated principal, which is
    what lateral movement analytics join on.
    """
    if (_text(view.get("Channel")) or "").lower() != "rpcfw" or _text(view.get("EventID", "EventId")) != "3":
        return
    event.event_category = "network"
    event.event_action = "rpc call"
    event.source_ip = _ip(view.get("ClientNetworkAddress")) or event.source_ip
    event.destination_ip = _ip(view.get("ServerNetworkAddress")) or event.destination_ip
    principal = _strip_domain(_text(view.get("ClientPrincipal")))
    if principal and principal != "-":
        event.user_name = principal


_SYSMON_CATEGORY = {
    "1": "process",
    "2": "file",
    "4": "host",
    "3": "network",
    "5": "process",
    "7": "process",
    "8": "process",
    "10": "process",
    "11": "file",
    "12": "configuration",
    "13": "configuration",
    "14": "configuration",
    "15": "file",
    "22": "network",
    "23": "file",
    "16": "host",
    "26": "file",
    "29": "file",
    "255": "host",
}


def _sysmon(event: Event, view: _View) -> None:
    """Give Sysmon events their own category, account and process fields.

    User is the account the process ran as; events 8 and 10 name it SourceUser. A
    collector's AccountName on the same record names the Sysmon service itself (SYSTEM),
    so it is never the actor.
    """
    if "sysmon" not in str(view.get("Channel") or "").lower():
        return
    code = _text(view.get("EventID", "EventId")) or ""
    event.event_category = _SYSMON_CATEGORY.get(code, event.event_category)
    user = _strip_domain(_text(view.get("User", "SourceUser")))
    # Some Sysmon events give only a SID, which names no account the other sources share.
    event.user_name = None if user and user.upper().startswith("S-1-") else user
    if code in {"8", "10"}:
        event.process_name = _text(view.get("SourceImage")) or event.process_name
        event.target_resource = _text(view.get("TargetImage")) or event.target_resource
    if code == "10":
        # The access mask decides whether the handle can read memory, so it is what
        # checks on LSASS match. Lower case keeps 0x1FFFFF and 0x1fffff the same.
        access = (_text(view.get("GrantedAccess")) or "").strip().lower()
        if re.fullmatch(r"0x[0-9a-f]{1,8}", access):
            event.event_action = f"process access {access}"
    elif code in {"12", "13", "14"}:
        event.target_resource = _text(view.get("TargetObject"), 500) or event.target_resource
    elif code in {"6", "7"}:
        # The driver or module that was loaded, which is what image load checks name.
        event.file_path = _text(view.get("ImageLoaded"), 500) or event.file_path


def _kernel_file(event: Event, view: _View) -> None:
    """Put the file a Kernel-File ETW event names in file_path, not process_name.

    These events call the file FileName, which Defender uses for the process image, so
    the shared mapping would read the file as the program. The provider names no
    program; a collector that adds one writes Image or ProcessName.
    """
    if windows_service(view.get("Channel")) != "kernel-file":
        return
    event.event_category = "file"
    event.file_path = _text(view.get("FileName"), 500) or event.file_path
    event.process_name = _text(view.get("Image", "ProcessName"))


def _activity_operation(event: Event, view: _View) -> None:
    """Prefer the provider operation (Microsoft.Authorization/roleAssignments/write).

    Sentinel's AzureActivity OperationName is display text ("Create role assignment");
    the stable identifier is OperationNameValue. Rules match the identifier.
    """
    value = _text(view.get("OperationNameValue"))
    if value and "/" in value and event.log_service == "activitylogs":
        display = event.event_action
        event.event_action = value
        if display and display.lower() != value.lower():
            event.message = f"{display} | {event.message}" if event.message else display


# Lowercased field names asked for by the normalizers. The names come from this module,
# so the cache stays small; the cap guards against a caller passing record keys.
_LOWERED: dict[str, str] = {}
_LOWERED_MAX = 4096


def _lowered(name: str) -> str:
    low = _LOWERED.get(name)
    if low is None:
        low = name.lower()
        if len(_LOWERED) < _LOWERED_MAX:
            _LOWERED[name] = low
    return low


class _View:
    __slots__ = ("raw", "_lower")

    def __init__(self, record: dict[str, Any]) -> None:
        self.raw = record
        self._lower = {str(key).lower(): value for key, value in record.items()}

    def get(self, *names: str) -> Any:
        # Called tens of times per record, so it avoids repeated lookups and lowering.
        raw = self.raw
        for name in names:
            value = raw.get(name)
            if value is not None and value != "":
                return value
        lower = self._lower
        for name in names:
            value = lower.get(_LOWERED.get(name) or _lowered(name))
            if value is not None and value != "":
                return value
        return None

    def keys_lower(self) -> set[str]:
        return set(self._lower)


def _microsoft_kind(dataset: str, path: Path, view: _View) -> Kind:
    key = "".join(ch for ch in dataset.lower() if ch.isalnum() or ch == "_")
    hint = _provider_hint(path)
    if _is_linux_sysmon(view):
        # Checked first: forwarded through Sentinel's Syslog table, these events would
        # otherwise be stored as plain syslog, and their channel names Sysmon.
        return ("linux", "linux", "sysmon", "process")
    if hint == "defender" or key in _DEFENDER:
        product, service, category = _DEFENDER.get(key, ("defender", "hunting", "host"))
        return ("defender", product, service, category)
    if key in _SENTINEL and hint in {"sentinel", "entra", "ual", "azure_activity"}:
        provider, product, service, category = _SENTINEL[key]
        if service == "event":
            # Sentinel's Event table holds every other Windows log, named in EventLog.
            service = windows_service(view.get("EventLog", "Channel")) or service
        if hint == "entra":
            provider = "entra"
        elif hint == "ual":
            provider = "ual"
        elif hint == "azure_activity":
            provider = "azure_activity"
        return (provider, product, service, category)
    if "riskeventtype" in view.keys_lower() and {"detecteddatetime", "activitydatetime"} & view.keys_lower():
        # A riskDetection from Microsoft Graph's Identity Protection API.
        return ("entra", "entra", "riskdetection", "iam")
    if hint == "entra" or "createddatetime" in view.keys_lower():
        if "activitydisplayname" in view.keys_lower():
            return ("entra", "entra", "auditlogs", "iam")
        return ("entra", "entra", "signinlogs", "authentication")
    keys = view.keys_lower()
    if hint == "ual" or (("creationdate" in keys or "creationtime" in keys) and "workload" in keys):
        if _ual_sign_in(view):
            return ("ual", "entra", "signinlogs", "authentication")
        if _ual_directory_audit(view):
            return ("ual", "entra", "auditlogs", "iam")
        return ("ual", "m365", "unifiedaudit", "iam")
    if hint == "azure_activity" or "operationname" in keys:
        return ("azure_activity", "azure", "activitylogs", "cloud")
    if "eventid" in keys and "channel" in keys:
        # Windows events saved as XML name their log in Channel.
        service = windows_service(view.get("Channel")) or "event"
        category = "process" if service in {"sysmon", "powershell"} else "host"
        return ("windows", "windows", service, category)
    if "cip" in keys or "csuristem" in keys or "csuristem_s" in keys:
        return (hint if hint != "sentinel" else "sentinel", "web", "iis", "web")
    if "scriptblocktext" in keys or "payload" in keys:
        return ("sentinel", "windows", "powershell", "process")
    if "timegenerated" in keys:
        return ("sentinel", "azure", "diagnostics", "other")
    return (hint, "other", "other", "other")


_UAL_SIGN_IN = {"userloggedin": "success", "userloginfailed": "failure"}

# Unified Audit Log fields that community Sigma rules for Microsoft 365 check. Each is
# kept only in a shape that cannot carry free text: ids as GUIDs, and the mail and
# sign-in values as the plain words Microsoft writes there.
_GUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_UAL_WORD = re.compile(r"[A-Za-z]{1,40}")
_UAL_REQUEST_TYPE = re.compile(r"[A-Za-z0-9:_.-]{1,60}")
_UAL_CMDLET = re.compile(r"[A-Za-z]{1,20}-[A-Za-z0-9]{1,60}")
# Compliance center cmdlets log their parameters as -Name "value" text.
_CMDLET_PARAMETER = re.compile(r'-([A-Za-z][A-Za-z0-9]{0,63})(?:\s+"([^"]{0,200})")?')
_CMDLET_PARAMETERS_MAX = 20_000
# Parameters whose values are fixed option names that say what a content search action
# did (an export, its format, a purge). Every other value is left out: they hold search
# names, queries, mailbox addresses and, for -IncludeCredential, download credentials.
_CMDLET_OPTION_PARAMETERS = {
    "Export",
    "Format",
    "ExchangeArchiveFormat",
    "SharePointArchiveFormat",
    "Scope",
    "Scenario",
    "Purge",
    "PurgeType",
    "Preview",
    "Report",
    "EnableDedupe",
}
_CMDLET_PAYLOAD_MAX = 300


def _cmdlet_parameters(raw: object) -> list[tuple[str, str | None]]:
    """Parameter names of a logged cmdlet, each with its value when the value is an option name."""
    pairs: list[tuple[str, object]] = []
    if isinstance(raw, list):
        for item in raw[:50]:
            if isinstance(item, dict) and isinstance(item.get("Name"), str):
                pairs.append((item["Name"], item.get("Value")))
    elif isinstance(raw, str):
        for match in _CMDLET_PARAMETER.finditer(raw[:_CMDLET_PARAMETERS_MAX]):
            pairs.append((match.group(1), match.group(2)))
            if len(pairs) >= 50:
                break
    found: list[tuple[str, str | None]] = []
    for name, value in pairs:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", name):
            continue
        text = str(value).strip() if isinstance(value, (str, int, bool)) else ""
        kept = text if name in _CMDLET_OPTION_PARAMETERS and _UAL_WORD.fullmatch(text) else None
        found.append((name, kept))
    return found


def _ual_fields(view: _View, extra: dict[str, object]) -> None:
    """Unified Audit Log fields for community Microsoft 365 rules, from the Management
    API's records or Sentinel's OfficeActivity table."""
    workload = view.get("Workload", "OfficeWorkload")
    if not isinstance(workload, str) or not workload.strip():
        return
    workload = workload.strip()[:200]
    extra.setdefault("Workload", workload)
    for key in ("ApplicationId", "ObjectId"):
        value = view.get(key)
        if isinstance(value, str) and _GUID.fullmatch(value.strip()):
            extra[key] = value.strip()
    request = _extended(view, "RequestType")
    if isinstance(request, str) and _UAL_REQUEST_TYPE.fullmatch(request):
        extra["RequestType"] = request
    for key in ("Directionality", "DeliveryAction"):
        value = view.get(key)
        if isinstance(value, str) and _UAL_WORD.fullmatch(value.strip()):
            extra[key] = value.strip()
    if workload.lower() != "securitycompliancecenter":
        return
    name = view.get("Name")
    if view.get("AlertId") and isinstance(name, str) and name.strip():
        # An alert's policy name, such as "Suspicious inbox forwarding".
        extra["AlertName"] = name.strip()[:200]
    operation = view.get("Operation")
    if isinstance(operation, str) and _UAL_CMDLET.fullmatch(operation) and view.get("Parameters"):
        # The cmdlet as run, with option values only: New-ComplianceSearchAction -Export
        # True -ExchangeArchiveFormat PerUserPst.
        parts = [operation]
        for key, value in _cmdlet_parameters(view.get("Parameters")):
            parts.append(f"-{key} {value}" if value else f"-{key}")
        extra["Payload"] = " ".join(parts)[:_CMDLET_PAYLOAD_MAX]


def _extended(view: _View, name: str) -> object:
    """A value from the Unified Audit Log's ExtendedProperties name/value list."""
    pairs = _as_obj(view.get("ExtendedProperties"))
    if not isinstance(pairs, list):
        return None
    for pair in pairs[:50]:
        if isinstance(pair, dict) and str(pair.get("Name", "")).lower() == name.lower():
            return pair.get("Value")
    return None


def _ual_directory_audit(view: _View) -> bool:
    """A directory change the Unified Audit Log copied from Entra audit logs (RecordType 8)."""
    return str(view.get("Workload") or "").lower() == "azureactivedirectory" and str(view.get("RecordType")) == "8"


def _ual_sign_in(view: _View) -> str | None:
    """Outcome of an Entra sign-in as the Unified Audit Log records it, or None.

    ResultStatus on these records describes the audit write, so UserLoginFailed often
    carries ResultStatus Success. The operation name is the sign-in outcome.
    """
    if str(view.get("Workload") or "").lower() != "azureactivedirectory":
        return None
    return _UAL_SIGN_IN.get(str(view.get("Operation") or "").lower())


def _provider_hint(path: Path) -> str:
    low = str(path).replace("\\", "/").lower()
    if "defender-xdr" in low or "/hunting/" in low:
        return "defender"
    if "m365-ual" in low or "officeactivity" in low:
        return "ual"
    if "activity-log" in low or "insights-activity-logs" in low:
        return "azure_activity"
    if "/entra" in low or low.startswith("entra"):
        return "entra"
    return "sentinel"


def _elastic_kind(dataset: str, record: dict[str, Any]) -> tuple[str, str, str]:
    low = dataset.lower()
    if low.startswith("metrics") or ".metric" in low:
        return ("elastic", "metrics", "metric")
    channel = str(_ecs(record, "winlog.channel") or "").lower()
    if low.startswith("sysmon_linux") or channel.startswith("linux-sysmon"):
        return ("linux", "sysmon", "process")
    service = windows_service(_ecs(record, "winlog.channel"))
    if service is not None:
        return ("windows", service, "process" if service in {"sysmon", "powershell"} else "host")
    if "sysmon" in low:
        return ("windows", "sysmon", "process")
    if "powershell" in low:
        return ("windows", "powershell", "process")
    if low in {"system.security", "windows.security"} or low.endswith(".security"):
        return ("windows", "security", "host")
    if "iis" in low:
        return ("web", "iis", "web")
    if "auditd" in low:
        return ("linux", "auditd", "host")
    if low.endswith("system.auth") or low.endswith(".auth") or "auth.log" in low:
        return ("linux", "auth", "authentication")
    if "syslog" in low:
        return ("linux", "syslog", "host")
    if "k8s" in low or "kubernetes" in low:
        return ("k8s", "audit", "iam")
    if low == "github.audit":
        return ("github", "audit", "iam")
    if low == "opencanary.events":
        return ("opencanary", "events", "network")
    if "falco" in low:
        return ("falco", "events", "alert")
    if "signin" in low:
        return ("entra", "signinlogs", "authentication")
    if "auditlog" in low:
        return ("entra", "auditlogs", "iam")
    if "graph" in low:
        return ("azure", "graph", "cloud")
    if "activitylog" in low or "activity-log" in low:
        return ("azure", "activitylogs", "cloud")
    if "application_gateway" in low or "appgateway" in low or low.startswith("agw"):
        return ("web", "applicationgateway", "web")
    if "defender" in low and ("alert" in low or "incident" in low):
        return ("defender", "alert", "alert")
    if "defender" in low:
        return ("windows", "defender", "host")
    if _ecs(record, "http.request.method") or _ecs(record, "url.path"):
        return ("web", "application", "web")
    category = _ecs_category(_ecs(record, "event.category")) or "other"
    return ("elastic", low.split(".")[-1][:40] or "event", category)


def _elastic_is_alert(record: dict[str, Any], dataset: str, path: Path) -> bool:
    kind = _text(_ecs(record, "event.kind"))
    if kind in {"alert", "signal"}:
        return True
    if "security-alerts" in path.name.lower():
        return True
    low = dataset.lower()
    return "alert" in low or low.endswith("incident")


_SIGN_IN = "Sign-in activity"


def _status_code(view: _View) -> str | None:
    """The result code of a sign-in that keeps it in a status object, as Microsoft Graph's
    export does. Text, as Sentinel's ResultType is, so one value matches both exports."""
    status = _as_obj(view.get("status", "Status"))
    if not isinstance(status, dict):
        return None
    code = status.get("errorCode")
    if isinstance(code, bool) or not isinstance(code, (str, int)):
        return None
    return _text(str(code), 40)


def _action(view: _View) -> str | None:
    raw = view.get(
        "OperationName",
        "operationName",
        "ActivityDisplayName",
        "activityDisplayName",
        "ActionType",
        "Operation",
        "Activity",
        "Category",
        "verb",
    )
    name = _name_of(raw)
    client = _text(view.get("ClientAppUsed", "clientAppUsed"))
    if client and name:
        return f"{name} ({client})"
    if client and not name:
        # Only sign-ins name a client. Microsoft Graph's sign-in export has no operation
        # name, so it gets the one Sentinel's SigninLogs gives the same sign-in.
        return f"{_SIGN_IN} ({client})"
    if name:
        return name
    event_id = _text(view.get("EventID", "EventId"))
    if event_id:
        return f"event {event_id}"
    return None


def _user(view: _View) -> str | None:
    initiated = _as_obj(view.get("InitiatedBy", "initiatedBy"))
    if isinstance(initiated, dict):
        user_obj = initiated.get("user")
        app_obj = initiated.get("app")
        user = user_obj if isinstance(user_obj, dict) else {}
        app = app_obj if isinstance(app_obj, dict) else {}
        found = _person_name(user.get("userPrincipalName") or app.get("displayName") or app.get("servicePrincipalName"))
        if found:
            return found
    caller = _person_name(view.get("Caller", "caller"))
    if caller:
        return caller
    identity = _person_name(view.get("identity", "Identity"))
    if identity:
        return identity
    for key in (
        "UserPrincipalName",
        "userPrincipalName",
        "AccountUpn",
        "AccountName",
        "UserDisplayName",
        "SubjectUserName",
        "Account",
    ):
        found = _person_name(view.get(key))
        if found and found.lower() not in {"not available", "unknown"}:
            return found
    identifier = _person_name(view.get("UserId", "userId"))
    if identifier and "@" in identifier:
        return identifier
    sender = _person_name(view.get("SenderAddress"))
    if sender:
        return sender
    principal = _person_name(view.get("ServicePrincipalName", "servicePrincipalName"))
    if principal:
        return principal
    nested = _as_obj(view.get("user"))
    if isinstance(nested, dict):
        return _person_name(nested.get("username") or nested.get("userPrincipalName"))
    if isinstance(nested, list) and len(nested) == 1:
        return _person_name(nested[0])
    return None


def _person_name(value: object) -> str | None:
    """A display name or principal. Dicts and multi-value lists are not stored as names."""
    value = _as_obj(value)
    if isinstance(value, list):
        if len(value) == 1:
            return _person_name(value[0])
        return None
    if isinstance(value, dict):
        claims = value.get("claims")
        if isinstance(claims, dict):
            for key in ("upn", "unique_name", "preferred_username", "name"):
                found = _person_name(claims.get(key))
                if found:
                    return found
        for key in ("userPrincipalName", "displayName", "username", "name"):
            found = _person_name(value.get(key))
            if found:
                return found
        return None
    text = _text(value, 200)
    if not text or text[0] in "{[":
        return None
    return text


def _targets(view: _View) -> tuple[str | None, str | None]:
    user = _text(
        view.get(
            "TargetUserName", "TargetAccount", "TargetAccountUpn", "RecipientAddress", "MailboxOwnerUPN", "ObjectId"
        )
    )
    if user and user.lower() == "not available":
        user = None
    resource = _text(view.get("ResourceId", "_ResourceId", "ResourceDisplayName", "OfficeObjectId", "ObjectName"))
    targets = _as_obj(view.get("TargetResources", "targetResources"))
    if isinstance(targets, list):
        roles: list[str] = []
        users: list[str] = []
        for item in targets:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type") or "")
            display = _text(item.get("displayName") or item.get("userPrincipalName"))
            if kind.lower() in {"role", "directoryrole"} and display:
                roles.append(display)
            elif display:
                users.append(display)
            for prop in item.get("modifiedProperties") or []:
                if not isinstance(prop, dict):
                    continue
                new_value = _text(prop.get("newValue"), 300)
                label = str(prop.get("displayName") or "")
                if new_value and "role" in label.lower():
                    roles.append(new_value.strip('"'))
        if users and not user:
            user = users[0]
        if roles:
            resource = "; ".join(dict.fromkeys(roles))[:300]
    ual_resource = _ual_modified_resource(view) or _exchange_parameter_names(view)
    if ual_resource:
        resource = ual_resource
    requested = _requested_permissions(view)
    if requested:
        resource = requested
    if not resource:
        resource = _text(view.get("GroupName", "TargetUserName"))
    return user, resource


# Unified Audit Log directory records name what changed in ModifiedProperties. Only these
# values are read: role, permission, application and domain names. Other values can hold
# credential material, so they are never copied.
_UAL_RESOURCE_PROPERTIES = (
    "role.displayname",
    "role.wellknownobjectname",
    "approle.value",
    "approle.displayname",
    "application.displayname",
    "serviceprincipal.displayname",
)


# Exchange cmdlet parameters as the audit log records them, either a JSON list or the
# same list written with single quotes. Only the name and whether a value was set are read.
_EXCHANGE_PARAMETER = re.compile(
    r"""['"]Name['"]\s*:\s*['"]([A-Za-z][A-Za-z0-9]{0,63})['"]\s*,\s*['"]Value['"]\s*:\s*(['"]?)(.?)"""
)
_EXCHANGE_PARAMETERS_MAX = 20_000
# MoveToFolder is the one value read, and only to name a folder attackers use to hide
# replies from the mailbox owner. Any other folder name is dropped as rule text.
_EXCHANGE_FOLDER = re.compile(
    r"""['"]Name['"]\s*:\s*['"]MoveToFolder['"]\s*,\s*['"]Value['"]\s*:\s*['"]([^'"]{1,200})['"]"""
)
_HIDING_FOLDERS = {
    "rss feeds": "RSS Feeds",
    "rss subscriptions": "RSS Subscriptions",
    "conversation history": "Conversation History",
    "deleted items": "Deleted Items",
    "junk email": "Junk Email",
}


# Parameters that send mail to other recipients: inbox rules, Set-Mailbox and transport
# rules. Of their values only the domains of the addresses are kept, so an alert can say
# where mail goes without the case holding the addresses themselves.
_FORWARDING_PARAMETERS = frozenset(
    {
        "ForwardTo",
        "ForwardAsAttachmentTo",
        "RedirectTo",
        "ForwardingSmtpAddress",
        "ForwardingAddress",
        "BlindCopyTo",
        "CopyTo",
        "RedirectMessageTo",
        "AddToRecipients",
    }
)
_FORWARDING_VALUE_MAX = 4000
_FORWARDING_DOMAINS_MAX = 5
_MAIL_DOMAIN = re.compile(
    r"[A-Za-z0-9._%+'-]{1,64}@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,63})\b"
)
_EXCHANGE_PARAMETER_NAME = re.compile(r"""['"]Name['"]\s*:\s*['"]([A-Za-z][A-Za-z0-9]{0,63})['"]""")


def _mail_domains(value: object) -> list[str]:
    # An inbox rule writes recipients as "Name" [SMTP:a@b] or a@b, several split by ';'.
    # Internal recipients written as Exchange legacy names hold no address and add nothing.
    text = str(value)[:_FORWARDING_VALUE_MAX]
    found = (match.group(1).lower() for match in _MAIL_DOMAIN.finditer(text))
    return list(dict.fromkeys(found))[:_FORWARDING_DOMAINS_MAX]


def _forwarding_values(text: str) -> list[tuple[str, str]]:
    """Each forwarding parameter and the text of its value, from parameters written as text.

    The value runs to the next parameter's name, so quotes inside it (a display name) do
    not end it early.
    """
    names = list(_EXCHANGE_PARAMETER_NAME.finditer(text))
    pairs: list[tuple[str, str]] = []
    for index, match in enumerate(names):
        if match.group(1) not in _FORWARDING_PARAMETERS:
            continue
        end = names[index + 1].start() if index + 1 < len(names) else len(text)
        pairs.append((match.group(1), text[match.end() : min(end, match.end() + _FORWARDING_VALUE_MAX)]))
    return pairs


def _hiding_folder(value: object) -> str | None:
    # Exchange writes the folder as a name or a path such as ":\\RSS Subscriptions".
    text = str(value or "")[:200].replace("/", "\\").rstrip("\\")
    return _HIDING_FOLDERS.get(text.rsplit("\\", 1)[-1].strip().lower())


def _exchange_parameter_names(view: _View) -> str | None:
    """Names of the Exchange cmdlet parameters that were given a value.

    Values are left out: they hold addresses and rule text. The names are enough to tell
    a forwarding change (ForwardingSmtpAddress, BlindCopyTo) from a routine one, and an
    empty value (forwarding turned off) is not counted. A forwarding parameter also adds
    the domains its addresses go to, as ForwardTo:example.org, so an alert says where mail
    is sent.
    """
    # The Management API calls the column Workload; Sentinel's OfficeActivity table calls
    # it OfficeWorkload.
    if str(view.get("Workload", "OfficeWorkload") or "").lower() != "exchange":
        return None
    raw = view.get("Parameters")
    names: list[str] = []
    folder: str | None = None
    destinations: list[str] = []
    if isinstance(raw, list):
        for item in raw[:50]:
            if isinstance(item, dict):
                name = str(item.get("Name") or "")
                value = item.get("Value")
                if name and value not in (None, "", False):
                    names.append(name[:64])
                    if name == "MoveToFolder":
                        folder = _hiding_folder(value)
                    elif name in _FORWARDING_PARAMETERS:
                        destinations.extend(f"{name}:{domain}" for domain in _mail_domains(value))
    elif isinstance(raw, str):
        text = raw[:_EXCHANGE_PARAMETERS_MAX]
        for match in _EXCHANGE_PARAMETER.finditer(text):
            quote, first = match.group(2), match.group(3)
            empty = first == quote if quote else first in {"", "N", "n", "F", "f"}
            if not empty:
                names.append(match.group(1))
            if len(names) >= 50:
                break
        found = _EXCHANGE_FOLDER.search(text)
        if found:
            folder = _hiding_folder(found.group(1))
        for name, value in _forwarding_values(text):
            destinations.extend(f"{name}:{domain}" for domain in _mail_domains(value))
    # First, so the 300 character cap never cuts them off.
    names[:0] = destinations[:_FORWARDING_DOMAINS_MAX]
    if folder:
        names.insert(0, f"MoveToFolder:{folder}")
    return ", ".join(dict.fromkeys(names))[:300] if names else None


# Application permissions (app roles) that let an application take over the directory or
# read every mailbox or file without a user. Ids are from Microsoft's Graph permissions
# reference; full_access_as_app belongs to Exchange Online. Delegated scopes have other ids.
_GRAPH = "00000003-0000-0000-c000-000000000000"
_EXCHANGE = "00000002-0000-0ff1-ce00-000000000000"
_PRIVILEGED_APP_ROLES = {
    (_GRAPH, "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"): "RoleManagement.ReadWrite.Directory",
    (_GRAPH, "06b708a9-e830-4db3-a914-8e69da51d44f"): "AppRoleAssignment.ReadWrite.All",
    (_GRAPH, "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9"): "Application.ReadWrite.All",
    (_GRAPH, "19dbc75e-c2e2-444c-a770-ec69d8559fc7"): "Directory.ReadWrite.All",
    (_GRAPH, "50483e42-d915-4231-9639-7fdb7fd190e5"): "UserAuthenticationMethod.ReadWrite.All",
    (_GRAPH, "29c18626-4985-4dcd-85c0-193eef327366"): "Policy.ReadWrite.AuthenticationMethod",
    (_GRAPH, "01c0a623-fc9b-48e9-b794-0756f8e8f067"): "Policy.ReadWrite.ConditionalAccess",
    (_GRAPH, "7e05723c-0bb0-42da-be95-ae9f08a6e53c"): "Domain.ReadWrite.All",
    (_GRAPH, "741f803b-c850-494e-b5df-cde7c675a1ca"): "User.ReadWrite.All",
    (_GRAPH, "810c84a8-4a9e-49e6-bf7d-12d183f40d01"): "Mail.Read",
    (_GRAPH, "e2a3a72e-5f79-4c64-b1b1-878b674786c9"): "Mail.ReadWrite",
    (_GRAPH, "b633e1c5-b582-4048-a93e-9f11b44c7e96"): "Mail.Send",
    (_GRAPH, "6931bccd-447a-43d1-b442-00a195474933"): "MailboxSettings.ReadWrite",
    (_GRAPH, "75359482-378d-4052-8f01-80520e7db3cd"): "Files.ReadWrite.All",
    (_GRAPH, "a82116e5-55eb-4c41-a434-62fe8a61c773"): "Sites.FullControl.All",
    (_GRAPH, "9492366f-7969-46a4-8d15-ed1a20078fff"): "Sites.ReadWrite.All",
    (_EXCHANGE, "dc890d15-9560-4a4c-9b7f-a736ec74ec40"): "full_access_as_app",
}
_REQUESTED_PREFIX = "Requested application permissions added: "
_RESOURCE_ACCESS_MAX = 65_536


def _requested_permissions(view: _View) -> str | None:
    """Privileged application permissions newly added to an application's required list.

    An application asks for permissions in RequiredResourceAccess before anyone consents
    (T1098.003). Only the ids in that list are read, never other property values, and
    only permissions that were not already in the old list and are in the table above
    are named.
    """
    pairs: list[tuple[object, object]] = []
    props = _as_obj(view.get("ModifiedProperties"))
    if isinstance(props, list):
        for prop in props[:50]:
            if isinstance(prop, dict) and str(prop.get("Name") or "").lower() == "requiredresourceaccess":
                pairs.append((prop.get("NewValue"), prop.get("OldValue")))
    targets = _as_obj(view.get("TargetResources", "targetResources"))
    if isinstance(targets, list):
        for item in targets[:20]:
            if not isinstance(item, dict) or not isinstance(item.get("modifiedProperties"), list):
                continue
            for prop in item["modifiedProperties"][:50]:
                if isinstance(prop, dict) and str(prop.get("displayName") or "").lower() == "requiredresourceaccess":
                    pairs.append((prop.get("newValue"), prop.get("oldValue")))
    added: list[str] = []
    for new_value, old_value in pairs:
        before = _app_roles(old_value)
        for key in _app_roles(new_value):
            name = _PRIVILEGED_APP_ROLES.get(key)
            if name and key not in before:
                added.append(name)
    if not added:
        return None
    return (_REQUESTED_PREFIX + ", ".join(sorted(set(added))))[:300]


def _app_roles(value: object) -> set[tuple[str, str]]:
    """(resource app id, app role id) pairs in a RequiredResourceAccess value.

    The directory writes RequiredAppPermissions entries, where DirectAccessGrant marks an
    application permission; Graph-shaped values use resourceAccess entries of type Role.
    """
    if isinstance(value, str):
        if len(value) > _RESOURCE_ACCESS_MAX:
            return set()
        value = _as_obj(value)
    if not isinstance(value, list):
        return set()
    found: set[tuple[str, str]] = set()
    for resource in value[:100]:
        if not isinstance(resource, dict):
            continue
        lowered = {str(key).lower(): item for key, item in resource.items()}
        app = str(lowered.get("resourceappid") or "").strip().lower()
        entries = lowered.get("requiredapppermissions") or lowered.get("resourceaccess")
        if not app or not isinstance(entries, list):
            continue
        for entry in entries[:500]:
            if not isinstance(entry, dict):
                continue
            fields = {str(key).lower(): item for key, item in entry.items()}
            role = str(fields.get("entitlementid") or fields.get("id") or "").strip().lower()
            if "directaccessgrant" in fields:
                application = fields.get("directaccessgrant") is True
            else:
                application = str(fields.get("type") or "").lower() == "role"
            if role and application:
                found.add((app, role))
    return found


def _ual_modified_resource(view: _View) -> str | None:
    props = _as_obj(view.get("ModifiedProperties"))
    if not isinstance(props, list):
        return None
    domain_change = "domain" in str(view.get("Operation") or "").lower()
    found: list[str] = []
    for prop in props[:50]:
        if not isinstance(prop, dict):
            continue
        name = str(prop.get("Name") or "").lower()
        if name not in _UAL_RESOURCE_PROPERTIES and not (domain_change and name == "name"):
            continue
        value = _text(prop.get("NewValue"), 200)
        if value:
            # Some values are JSON lists of one string, such as ["contoso.com"].
            found.append(value.strip().strip("[]").strip().strip('"').strip())
    found = [item for item in found if item]
    return "; ".join(dict.fromkeys(found))[:300] if found else None


def _message(view: _View, action: str | None, resource: str | None) -> str | None:
    parts: list[str] = []
    for key in (
        "ResultDescription",
        "failureReason",
        "Message",
        "msg_s",
        "RenderedDescription",
        "SyslogMessage",
        "DetailedMessage",
        "Description",
        "ResultStatus",
        "Category",
    ):
        bit = _text(view.get(key), 400)
        if bit and bit not in parts:
            parts.append(bit)
    client = _text(view.get("ClientAppUsed", "clientAppUsed"))
    if client:
        parts.append(f"client_app={client}")
    if resource and resource not in " ".join(parts):
        parts.append(resource)
    props = _text(view.get("Properties", "EventData", "ParameterXml", "AdditionalDetails"), 600)
    lowered = (props or "").lower()
    # Directory replication rights appear as GUIDs in XML and by name in text renderings.
    if props and (
        "1131f6a" in lowered or "replicating directory changes" in lowered or "role" in lowered or len(parts) < 2
    ):
        parts.append(props)
    if not parts and action:
        return action
    return " | ".join(parts)[:1500] if parts else None


def _microsoft_outcome(view: _View, category: str) -> str:
    ual = _ual_sign_in(view)
    if ual:
        return ual
    status = _as_obj(view.get("status", "Status"))
    if isinstance(status, dict):
        code = status.get("errorCode", status.get("code"))
        if code is not None:
            return _outcome(code)
    for key in (
        "ResultType",
        "Result",
        "ActivityStatus",
        "ActivityStatusValue",
        "ResultStatus",
        "StatusCode",
        "resultType",
    ):
        value = view.get(key)
        if value not in (None, ""):
            return _outcome(value)
    action = _text(view.get("ActionType", "action_s", "Action")) or ""
    lowered = action.lower()
    if "fail" in lowered or lowered in {"block", "blocked", "deny", "denied"}:
        return "failure"
    if lowered in {"allow", "allowed", "success", "logonsuccess"}:
        return "success"
    if category == "metric":
        return "unknown"
    return "unknown"


def _outcome(value: object) -> str:
    text = str(value).strip().lower()
    if text in {"0", "success", "succeeded", "true", "ok", "allowed", "allow"}:
        return "success"
    if text in {"failure", "failed", "false", "denied", "deny", "error", "block", "blocked"}:
        return "failure"
    if text.isdigit():
        return "success" if text == "0" else "failure"
    if any(token in text for token in ("fail", "denied", "error", "block")):
        return "failure"
    if "success" in text:
        return "success"
    return "unknown"


def _extra_microsoft(view: _View) -> str:
    keep = (
        "ResultType",
        "ConditionalAccessStatus",
        "Category",
        "LogonType",
        "LogonTypeName",
        "ActionType",
        "Workload",
        "RecordType",
        "AppId",
        "RiskLevelDuringSignIn",
        "RuleId",
        "PolicyMode",
        "OperationNameValue",
        "ActivityStatusValue",
        "ClientAppUsed",
        "AuthenticationProtocol",
        "TicketEncryptionType",
        "ServiceName",
        "Status",
        "SubStatus",
        "ResultStatus",
        # Entra ID sign-in and audit fields, and Azure activity fields, that community
        # Sigma rules check.
        "ResultDescription",
        "AuthenticationRequirement",
        "ResourceDisplayName",
        "RiskState",
        "HomeTenantId",
        "ResourceTenantId",
        "OperationName",
        "ActivityDisplayName",
        "LoggedByService",
        "ResourceId",
        "ResultReason",
        # Identity Protection risk detections.
        "RiskEventType",
        "RiskLevel",
        "RiskDetail",
        "DetectionTimingType",
        "TokenIssuerType",
    )
    extra: dict[str, object] = {}
    for key in keep:
        value = view.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            extra[key] = value if not isinstance(value, str) else value[:200]
    _entra_nested(view, extra)
    if view.get("Channel", "EventLog"):
        # Windows event log records: the fields community Sigma rules check.
        named = _windows_named_fields(view)
        for key in SIGMA_EXTRA_FIELDS:
            if key in extra:
                continue
            value = view.get(key)
            if value is None:
                value = named.get(key)
            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                extra[key] = value if not isinstance(value, str) else value[:EXTRA_VALUE_LIMIT]
    changed = _modified_property_names(view)
    if changed:
        extra["ModifiedProperties"] = changed
    _audit_targets(view, extra)
    weakened = policy_weakening(view)
    if weakened is not None:
        summary, kinds = weakened
        extra["PolicyWeakened"] = summary
        extra["PolicyWeakenedKinds"] = ",".join(kinds)
    _ual_fields(view, extra)
    return dumps(extra)


def _entra_nested(view: _View, extra: dict[str, object]) -> None:
    """Entra ID sign-in fields that sit in nested objects, under the flat names Sentinel's
    SigninLogs table uses. Graph and diagnostic exports keep the result in status and the
    country in location; every export keeps the device in DeviceDetail."""
    status = _as_obj(view.get("status", "Status"))
    if isinstance(status, dict):
        for key, name in (("ResultType", "errorCode"), ("ResultDescription", "failureReason")):
            value = status.get(name)
            if key not in extra and isinstance(value, (str, int)) and not isinstance(value, bool):
                # Sentinel's SigninLogs table keeps the error code as text, so Graph's number
                # is stored the same way and one rule value matches both exports.
                extra[key] = str(value)[:200]
    location = view.get("Location", "location")
    if isinstance(location, str) and location.strip() and not location.lstrip().startswith("{"):
        extra["Location"] = location.strip()[:200]
    else:
        place = _as_obj(location) or _as_obj(view.get("LocationDetails"))
        if isinstance(place, dict):
            country = place.get("countryOrRegion")
            if isinstance(country, str) and country:
                extra["Location"] = country[:200]
    device = _as_obj(view.get("DeviceDetail", "deviceDetail"))
    if isinstance(device, dict):
        for key, name in (
            ("DeviceId", "deviceId"),
            ("DeviceTrustType", "trustType"),
            ("DeviceIsCompliant", "isCompliant"),
        ):
            value = device.get(name)
            if isinstance(value, bool):
                extra[key] = "true" if value else "false"
            elif isinstance(value, str) and (value or key == "DeviceId"):
                # An empty device id is kept: it marks a device Entra does not know,
                # which rules for sign-ins from unknown devices look for.
                extra[key] = value[:200]
    # The named networks (trusted locations) the sign-in came from, as Sentinel writes
    # them: a JSON list, "[]" when none matched.
    networks = view.get("NetworkLocationDetails", "networkLocationDetails")
    if isinstance(networks, list):
        extra["NetworkLocationDetails"] = dumps(networks)[:300]
    elif isinstance(networks, str) and networks.strip():
        extra["NetworkLocationDetails"] = networks.strip()[:300]


def _windows_named_fields(view: _View) -> dict[str, object]:
    """Sigma's names for Windows event fields that a record spells another way.

    Provider_Name is the event's provider, which readers keep as Provider (and Sentinel's
    Event table as Source). Defender and some other providers name their fields with
    spaces ("New Value", "Feature Name"); Sigma rules drop the space or use an
    underscore, so both forms are offered. Sentinel's Event table keeps the event's
    fields only inside its EventData XML, so those are read from there last.
    """
    named: dict[str, object] = {}
    provider = view.get("Provider_Name", "ProviderName", "Provider")
    if provider is None and view.get("EventLog") and not view.get("Channel"):
        provider = view.get("Source")
    if provider is None:
        provider = view.get("SourceName")
    if provider is not None:
        named["Provider_Name"] = provider
    channel = view.get("Channel", "EventLog")
    if channel is not None:
        named["Channel"] = channel
    for key, value in view.raw.items():
        if isinstance(key, str) and " " in key:
            named.setdefault(key.replace(" ", ""), value)
            named.setdefault(key.replace(" ", "_"), value)
    raw = view.raw.get("EventData")
    if isinstance(raw, str) and "<Data" in raw and not view.raw.get("Channel"):
        for match in _EVENTDATA_FIELD.finditer(raw[:8000]):
            named.setdefault(match.group("name"), match.group("value"))
    return named


# Directory properties whose new values are kept, because community rules match on them
# and they name roles, policies or flags rather than holding credential material. Every
# other value is dropped (see _modified_property_names).
_KEPT_PROPERTY_VALUES = frozenset(
    {
        "role.displayname",
        "role.templateid",
        "role.wellknownobjectname",
        "included updated properties",
        "strongauthenticationrequirement",
        "consentcontext.isadminconsent",
        "consentcontext.isapponly",
    }
)


def _audit_targets(view: _View, extra: dict[str, object]) -> None:
    """What an Entra directory audit record acted on, for community rules.

    TargetResources is the record's list of targets: their type, name and id, and the
    role names and ids written into the changed properties. TargetType is the first
    target's type. ModifiedValues holds the new values of the properties named in
    _KEPT_PROPERTY_VALUES only. AdditionalInfo is the additionalInfo entry of
    AdditionalDetails, the text Entra writes for actions such as a LAPS password read.
    """
    targets = _as_obj(view.get("TargetResources", "targetResources"))
    if isinstance(targets, list):
        described: list[str] = []
        kept: list[str] = []
        for item in targets:
            if not isinstance(item, dict):
                continue
            kind = item.get("type")
            if isinstance(kind, str) and kind.strip() and "TargetType" not in extra:
                extra["TargetType"] = kind.strip()[:80]
            parts = [
                str(item.get(name)).strip()[:120]
                for name in ("type", "displayName", "userPrincipalName", "id")
                if isinstance(item.get(name), str) and str(item.get(name)).strip()
            ]
            for prop in item.get("modifiedProperties") or []:
                if not isinstance(prop, dict):
                    continue
                name = prop.get("displayName")
                value = prop.get("newValue")
                if not isinstance(name, str) or not isinstance(value, str):
                    continue
                label = name.strip().lower()
                if label not in _KEPT_PROPERTY_VALUES:
                    continue
                value = value.strip()[:300]
                kept.append(f"{name.strip()}={value}")
                if label.startswith("role."):
                    parts.append(value.strip('"'))
                elif label == "consentcontext.isadminconsent":
                    extra["IsAdminConsent"] = value.strip('"').lower()[:10]
            if parts:
                described.append(" ".join(parts))
        if described:
            extra["TargetResources"] = "; ".join(described)[:600]
        if kept:
            extra["ModifiedValues"] = "; ".join(kept)[:600]
    details = _as_obj(view.get("AdditionalDetails", "additionalDetails"))
    if isinstance(details, list):
        for entry in details:
            if isinstance(entry, dict) and str(entry.get("key") or "").lower() == "additionalinfo":
                info = entry.get("value")
                if isinstance(info, str) and info.strip():
                    extra["AdditionalInfo"] = info.strip()[:300]
                break


def _modified_property_names(view: _View) -> str:
    """Names of directory properties an audit record changed, without their values.

    Values can hold credential material (key descriptions, federation subjects), so only
    the names are kept. They are enough to tell a federated credential from a rename.
    """
    targets = _as_obj(view.get("TargetResources", "targetResources"))
    if not isinstance(targets, list):
        return ""
    names: list[str] = []
    for item in targets:
        if not isinstance(item, dict):
            continue
        props = item.get("modifiedProperties")
        if not isinstance(props, list):
            continue
        for prop in props:
            if isinstance(prop, dict):
                name = prop.get("displayName")
                if isinstance(name, str) and name.strip():
                    names.append(name.strip()[:80])
    return ";".join(dict.fromkeys(names))[:200]


def _extra_elastic(record: dict[str, Any]) -> str:
    extra: dict[str, object] = {}
    code = _ecs(record, "winlog.event_id")
    if code is not None:
        extra["winlog.event_id"] = code if not isinstance(code, str) else code[:40]
    channel = _ecs(record, "winlog.channel")
    if isinstance(channel, str):
        extra["winlog.channel"] = channel[:80]
        extra.update(_elastic_windows_fields(record, channel))
    priority = _ecs(record, "falco.priority") or record.get("priority")
    if isinstance(priority, str):
        extra["priority"] = priority[:40]
    return dumps(extra)


def _elastic_windows_fields(record: dict[str, Any], channel: str) -> dict[str, object]:
    """The Sigma fields of a Windows event that Winlogbeat or Elastic Agent shipped.

    The event's own fields sit under winlog.event_data (or winlog.user_data), its
    provider in winlog.provider_name.
    """
    flat: dict[str, Any] = {"Channel": channel}
    provider = _ecs(record, "winlog.provider_name")
    if provider is not None:
        flat["Provider_Name"] = provider
    for part in ("winlog.event_data", "winlog.user_data"):
        data = _ecs(record, part)
        if isinstance(data, dict):
            for key, value in list(data.items())[:200]:
                if isinstance(key, str):
                    flat.setdefault(key, value)
    params = [flat[f"param{n}"] for n in range(1, 21) if isinstance(flat.get(f"param{n}"), str)]
    if params and "Data" not in flat:
        # Winlogbeat names the unnamed Data elements of classic providers param1, param2.
        flat["Data"] = " ".join(params)
    _name_positions(flat, _ecs(record, "winlog.event_id"))
    view = _View(flat)
    named = _windows_named_fields(view)
    fields: dict[str, object] = {}
    for key in SIGMA_EXTRA_FIELDS:
        value = view.get(key)
        if value is None:
            value = named.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            fields[key] = value if not isinstance(value, str) else value[:EXTRA_VALUE_LIMIT]
    return fields


def _ecs(record: dict[str, Any], dotted: str) -> Any:
    if dotted == "@timestamp":
        return record.get("@timestamp")
    current: Any = record
    for part in dotted.split("."):
        if isinstance(current, list):
            current = current[0] if current else None
        if not isinstance(current, dict):
            current = None
            break
        current = current.get(part)
    if current not in (None, "", []):
        return current
    flat = record.get(dotted)
    return flat if flat not in (None, "") else None


def _name_positions(flat: dict[str, Any], event_id: object) -> None:
    """Name a provider's unnamed values that Winlogbeat shipped as param1, param2."""
    positions = [flat.get(f"param{n}") for n in range(1, 21)]
    texts = [value if isinstance(value, str) else str(value) if isinstance(value, int) else "" for value in positions]
    for key, value in positional_fields(flat.get("Provider_Name"), event_id, texts).items():
        flat.setdefault(key, value)


def _apply_vendor_shapes(event: Event, record: dict[str, Any]) -> None:
    """Fill columns from vendor objects that are not already ECS."""
    if event.log_service == "rpcfw":
        data = _ecs(record, "winlog.event_data")
        flat: dict[str, Any] = dict(list(data.items())[:200]) if isinstance(data, dict) else {}
        flat["Provider_Name"] = _ecs(record, "winlog.provider_name")
        flat["Channel"] = _ecs(record, "winlog.channel")
        flat["EventID"] = _ecs(record, "winlog.event_id")
        _name_positions(flat, flat["EventID"])
        _rpc_firewall(event, _View(flat))
    if event.log_product == "opencanary":
        # Elastic's OpenCanary integration keeps the log type as opencanary.logtype.
        logtype = opencanary_code(_ecs(record, "opencanary.logtype"))
        if logtype:
            event.event_code = logtype
    if event.log_product == "github":
        # Elastic's GitHub integration keeps the audit event's names under github, nested
        # or as dotted keys.
        names = ("org", "business", "repo", "user", "team", "operation_type", "visibility")
        found = github_audit_extra({name: _ecs(record, f"github.{name}") for name in names})
        if found:
            current = loads(event.extra or "{}")
            merged = current if isinstance(current, dict) else {}
            merged.update(found)
            event.extra = dumps(merged)
    # Elastic's Kubernetes integration writes the audit event under kubernetes.audit;
    # older pipelines used k8s.audit.
    audit = _nested_dict(record, "kubernetes", "audit") or _nested_dict(record, "k8s", "audit")
    if audit is not None:
        event.log_product = "k8s"
        event.log_service = "audit"
        if event.event_category in {"", "other"}:
            event.event_category = "iam"
        verb = _text(audit.get("verb"))
        if verb:
            event.event_action = verb
        user = audit.get("user")
        if isinstance(user, dict):
            name = _person_name(user.get("username"))
            if name:
                event.user_name = name
        address = _ip(audit.get("sourceIPs"))
        if address:
            event.source_ip = address
        uri = _text(audit.get("requestURI"), 1500)
        if uri:
            event.url_path = uri
        target = k8s_target(audit)
        if target:
            event.target_resource = target
        status = audit.get("responseStatus")
        if isinstance(status, dict):
            code = _port(status.get("code"))
            if code is not None:
                event.http_status = code
        agent = _text(audit.get("userAgent"), 800)
        if agent and not event.user_agent:
            event.user_agent = agent
        found = k8s_audit_extra(audit)
        if found:
            current = loads(event.extra or "{}")
            merged = current if isinstance(current, dict) else {}
            merged.update(found)
            event.extra = dumps(merged)
    graph = _nested_dict(record, "azure", "graphactivitylogs")
    if graph is not None:
        event.log_product = "azure"
        event.log_service = "graph"
        event.event_category = "cloud"
        method = _text(graph.get("request_method"))
        if method:
            event.http_method = method.upper()
        address = _ip(graph.get("ipaddress"))
        if address:
            event.source_ip = address
        uri = _text(graph.get("request_uri"), 1500)
        if uri:
            event.url_path = uri
        code = _port(graph.get("response_status_code"))
        if code is not None:
            event.http_status = code
        if method and uri:
            event.event_action = f"{method.upper()} {uri}"[:300]
        app_id = _text(graph.get("app_id"))
        if app_id:
            event.service_name = app_id
    directory = _nested_dict(record, "azure", "auditlogs")
    if directory is not None:
        event.log_product = "entra"
        event.log_service = "auditlogs"
        if event.event_category in {"", "other"}:
            event.event_category = "iam"
        initiated = directory.get("InitiatedBy") or directory.get("initiatedBy")
        if isinstance(initiated, dict):
            user_obj = initiated.get("user")
            app_obj = initiated.get("app")
            actor = user_obj if isinstance(user_obj, dict) else {}
            app = app_obj if isinstance(app_obj, dict) else {}
            name = _person_name(
                actor.get("userPrincipalName") or app.get("displayName") or app.get("servicePrincipalName")
            )
            if name:
                event.user_name = name
            address = _ip(actor.get("ipAddress") or app.get("ipAddress"))
            if address:
                event.source_ip = address
        identity = _person_name(directory.get("Identity") or directory.get("identity"))
        if identity and not event.user_name:
            event.user_name = identity
        resource = _text(directory.get("Resource") or directory.get("resource"), 300)
        if resource and not event.target_resource:
            event.target_resource = resource


def _nested_dict(record: dict[str, Any], *path: str) -> dict[str, Any] | None:
    current: object = record
    for part in path:
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    if isinstance(current, dict):
        return current
    return None


def _ecs_category(value: object) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    text = _text(value)
    if not text:
        return None
    lowered = text.lower()
    aliases = {
        "authentication": "authentication",
        "iam": "iam",
        "network": "network",
        "process": "process",
        "file": "file",
        "web": "web",
        "configuration": "configuration",
        "session": "session",
        "intrusion_detection": "alert",
        "malware": "alert",
        "email": "email",
        "package": "process",
        "host": "host",
        "database": "database",
    }
    return aliases.get(lowered, "other")


def _name_of(value: object) -> str | None:
    value = _as_obj(value)
    if isinstance(value, dict):
        return _text(value.get("localizedValue") or value.get("value") or value.get("displayName"))
    return _text(value)


def _port(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int):
        return value if 0 <= value <= 65535 else None
    text = str(value).strip()
    if text.endswith(".0"):
        text = text[:-2]
    if text.isdigit():
        number = int(text)
        return number if 0 <= number <= 65535 else None
    return None


def _norm_severity(value: str | None) -> str | None:
    if not value:
        return None
    lowered = value.lower()
    if lowered in {"critical", "high", "medium", "low", "info", "informational"}:
        return "info" if lowered == "informational" else lowered
    if lowered in {"emergency", "alert", "fatal"}:
        return "critical"
    if lowered in {"error"}:
        return "high"
    if lowered in {"warning", "warn"}:
        return "medium"
    if lowered in {"notice", "debug", "verbose"}:
        return "low"
    return None
