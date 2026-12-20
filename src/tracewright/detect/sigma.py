"""A Sigma-compatible matcher.

This is an original implementation of the parts of Sigma that detection rules use:
selections (a mapping, or a list of mappings that any one may match), keyword lists,
boolean conditions with `1 of` and `all of`, wildcards in values, null values, and the
modifiers contains, startswith, endswith, re (with i, m and s), cidr (IPv4 and IPv6),
all, gt, gte, lt, lte, windash, cased, exists, base64, base64offset, the utf16
encodings, fieldref, which compares a field with another field of the same record, and
expand, which fills %name% placeholders with values the analyst lists for their site.
It exists so Tracewright can ship permissively licensed rules without a copyleft Sigma engine. A
`selection | count() > N` inside a timeframe runs as a count per time bucket. The older
Sigma aggregations, `<condition> | count|sum|avg|min|max(field) [by field] <op> N`, with
or without a timeframe, are turned into the matching correlation over a hidden rule
built from the condition. Sigma correlation rules (event_count, value_count, value_sum,
value_avg, value_percentile, temporal and temporal_ordered, chained or not) are linked
here and evaluated in sigma_correlation. Any other aggregation, and any modifier not
listed here, is rejected with a rule error.

Community rules name fields the way Sysmon, Windows Security and CloudTrail do
(CommandLine, Image, eventName). Those that Tracewright keeps map through
SIGMA_FIELD_MAP. A field it does not keep compiles to SQL NULL, so under three-valued
logic a check on it is never what makes a rule fire: it cannot match on its own, and a
filter on it suppresses rather than passes. A rule that could only fire through such
fields is rejected, and one that loads with some of them is reported as partial.
"""

from __future__ import annotations

import base64
import ipaddress
import itertools
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from tracewright.netmatch import MAX_NETWORKS, network_predicate, networks_predicate
from tracewright.schema import (
    FIELD_MAP,
    INT_COLUMNS,
    KEYWORD_COLUMNS,
    SIGMA_EXTRA_ALIASES,
    SIGMA_EXTRA_FIELDS,
    SIGMA_FIELD_MAP,
    WINDOWS_CHANNEL_SERVICES,
)

_COUNT = re.compile(
    r"^(?P<sel>[A-Za-z_][A-Za-z0-9_]*)\s*\|\s*count\(\s*\)\s*(?P<op>>=|<=|>|<)\s*(?P<n>\d+)\s*$",
    re.IGNORECASE,
)
# The older aggregation form, matched against the text after the last pipe so the match
# stays linear in the length of a condition. The text before the pipe is parsed like any
# other condition.
_AGGREGATION = re.compile(
    r"^\s*(?P<fn>count|sum|avg|min|max)\(\s*(?P<field>[A-Za-z_@][A-Za-z0-9_.@-]{0,127})?\s*\)"
    r"(?:\s+by\s+(?P<by>[A-Za-z_@][A-Za-z0-9_.@-]{0,127}))?"
    r"\s*(?P<op>>=|<=|==|=|>|<)\s*(?P<n>\d{1,9}(?:\.\d{1,6})?)\s*$",
    re.IGNORECASE,
)
_AGGREGATION_OPS = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte", "=": "eq", "==": "eq"}
_TIMEFRAME = re.compile(r"^(?P<n>\d+)\s*(?P<unit>[smhd])$", re.IGNORECASE)
_COUNT_OPS = {">": ">", ">=": ">=", "<": "<", "<=": "<="}
_TIMEFRAME_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_FIELD_NAME = re.compile(r"^[A-Za-z_@][A-Za-z0-9_.@-]{0,127}$")

# Rule files are read from a directory a user points at, so bound the work.
MAX_RULE_FILES = 20_000
# SigmaHQ's vulnerable driver rule lists over 4,000 hashes in about 290 KB; the total
# bounds a directory of many large files.
MAX_RULE_FILE_BYTES = 1024 * 1024
MAX_RULE_BYTES_TOTAL = 64 * 1024 * 1024
# Values one field check may expand to after windash and base64offset.
_MAX_VALUES = 512
# Correlation rules come as several YAML documents in one file; bound them too.
MAX_RULE_DOCUMENTS = 64
MAX_CORRELATION_RULES = 16
MAX_GROUP_BY = 8
MAX_TIMESPAN_SECONDS = 30 * 86400
# A correlation may count over another; deeper chains are refused.
MAX_CHAIN_DEPTH = 4
CORRELATION_TYPES = (
    "event_count",
    "value_count",
    "value_sum",
    "value_avg",
    "value_percentile",
    "temporal",
    "temporal_ordered",
)
# min() and max() exist only in the older aggregation form, so a correlation rule file
# cannot name them.
_AGGREGATION_KINDS = ("value_min", "value_max")
_VALUE_CORRELATIONS = {"value_count", "value_sum", "value_avg", "value_percentile", "value_min", "value_max"}
_CONDITION_OPS = ("gt", "gte", "lt", "lte", "eq", "neq")

_MATCH_MODIFIERS = ("contains", "startswith", "endswith", "re", "cidr", "gt", "gte", "lt", "lte")
_ENCODINGS = {"utf16le": "utf-16-le", "wide": "utf-16-le", "utf16be": "utf-16-be", "utf16": "utf-16"}
_KNOWN_MODIFIERS = {
    *_MATCH_MODIFIERS,
    *_ENCODINGS,
    "all",
    "windash",
    "cased",
    "exists",
    "base64",
    "base64offset",
    "i",
    "m",
    "s",
    "fieldref",
    "expand",
}


def _extra(key: str) -> str:
    return f"json_extract_string(extra, '$.\"{key}\"')"


# Field names that community rules for one product use, and where ingest keeps each. They
# are looked up only for that product's rules, because names such as category, location
# and eventType mean other things in other logs. Keys and expressions are fixed here, never
# taken from rule text.
_OPERATION = f"coalesce({_extra('OperationNameValue')}, {_extra('OperationName')})"
_ACTIVITY = f"coalesce({_extra('ActivityDisplayName')}, {_extra('OperationName')})"
_CHANGED = f"concat_ws('; ', {_extra('ModifiedProperties')}, {_extra('ModifiedValues')})"
_GCP_SERVICE = (
    "CASE WHEN lower(log_product) = 'google_workspace' "
    "THEN lower(log_service) || '.googleapis.com' ELSE cloud_service END"
)
# Only the audit log kind of logName is stored (activity, data_access and so on); the
# project or organization part before it is dropped.
_GCP_LOG_NAME = f"'cloudaudit.googleapis.com/' || {_extra('logKind')}"
_GWS_EVENT = f"coalesce({_extra('eventName')}, event_action)"
_AWS_REQUEST = f"concat_ws(' ', {_extra('requestParameters')}, {_extra('requestValues')})"
_AWS_REQUEST_PATHS = (
    "enable",
    "PublicAccessBlockConfiguration.BlockPublicAcls",
    "PublicAccessBlockConfiguration.IgnorePublicAcls",
    "PublicAccessBlockConfiguration.BlockPublicPolicy",
    "PublicAccessBlockConfiguration.RestrictPublicBuckets",
    "VersioningConfiguration.Status",
    "attribute",
    "layers",
)
_AWS_RESPONSE_PATHS = ("publiclyAccessible", "pendingModifiedValues.masterUserPassword", "exportTask.state")


def _aws_value(key: str, path: str) -> str:
    # Paths come from the fixed tuples above, never from rule text.
    quoted = ".".join(f'"{part}"' for part in path.split("."))
    return f"json_extract_string(extra, '$.\"{key}\".{quoted}')"


# A Unified Audit Log alert names the alert it raised in Name, under the activity
# AlertTriggered; later updates to the same alert are not counted as raising it again.
_M365_EVENT = (
    "CASE WHEN lower(event_action) = 'alerttriggered' THEN json_extract_string(extra, '$.\"AlertName\"') "
    "ELSE event_action END"
)


_SOURCE_FIELDS: dict[str, dict[str, str]] = {
    # Entra ID sign-in and audit logs and Azure activity logs, under the names of Azure
    # Monitor's diagnostic export and Sentinel's tables. An activity log's operationName
    # is the resource provider path (MICROSOFT.NETWORK/.../WRITE), which Sentinel's
    # AzureActivity table keeps as OperationNameValue.
    "azure": {
        "ResultType": _extra("ResultType"),
        "resultType": _extra("ResultType"),
        "ResultDescription": _extra("ResultDescription"),
        "AuthenticationRequirement": _extra("AuthenticationRequirement"),
        "properties.authenticationRequirement": _extra("AuthenticationRequirement"),
        "ResourceDisplayName": _extra("ResourceDisplayName"),
        "ConditionalAccessStatus": _extra("ConditionalAccessStatus"),
        "conditionalAccessStatus": _extra("ConditionalAccessStatus"),
        "RiskState": _extra("RiskState"),
        "DeviceDetail.trusttype": _extra("DeviceTrustType"),
        "DeviceDetail.trustType": _extra("DeviceTrustType"),
        "DeviceDetail.isCompliant": _extra("DeviceIsCompliant"),
        "DeviceDetail.deviceId": _extra("DeviceId"),
        "NetworkLocationDetails": _extra("NetworkLocationDetails"),
        # Identity Protection risk detections.
        "riskEventType": _extra("RiskEventType"),
        "RiskEventType": _extra("RiskEventType"),
        "riskLevel": _extra("RiskLevel"),
        "RiskLevel": _extra("RiskLevel"),
        "riskState": _extra("RiskState"),
        "riskDetail": _extra("RiskDetail"),
        "RiskDetail": _extra("RiskDetail"),
        "detectionTimingType": _extra("DetectionTimingType"),
        "tokenIssuerType": _extra("TokenIssuerType"),
        "properties.deviceDetail.deviceId": _extra("DeviceId"),
        "ClientApp": _extra("ClientAppUsed"),
        "Username": "user_name",
        "Location": _extra("Location"),
        "location": _extra("Location"),
        "AppId": _extra("AppId"),
        "appId": _extra("AppId"),
        "properties.appId": _extra("AppId"),
        "HomeTenantId": _extra("HomeTenantId"),
        "homeTenantId": _extra("HomeTenantId"),
        "ResourceTenantId": _extra("ResourceTenantId"),
        "resourceTenantId": _extra("ResourceTenantId"),
        "callerIpAddress": "source_ip",
        "Category": _extra("Category"),
        "category": _extra("Category"),
        "OperationName": _OPERATION,
        "operationName": _OPERATION,
        "ActivityDisplayName": _ACTIVITY,
        "properties.message": _ACTIVITY,
        "LoggedByService": _extra("LoggedByService"),
        "resourceId": _extra("ResourceId"),
        # What an audited change acted on. Only the property values ingest lists in
        # _KEPT_PROPERTY_VALUES are kept, so a rule that looks for another value misses.
        "TargetResources": _extra("TargetResources"),
        "properties.targetResources": _extra("TargetResources"),
        "Target": _extra("TargetResources"),
        "targetResources.type": _extra("TargetType"),
        "TargetResources.modifiedProperties": _CHANGED,
        "TargetResources.ModifiedProperties.DisplayName": _extra("ModifiedProperties"),
        "TargetResources.modifiedProperties.newValue": _extra("ModifiedValues"),
        "TargetResources.ModifiedProperties.NewValue": _extra("ModifiedValues"),
        "ConsentContext.IsAdminConsent": _extra("IsAdminConsent"),
        "failure_status_reason": _extra("ResultReason"),
        "properties.result": "event_outcome",
        "Status": "event_outcome",
        "activityType": _ACTIVITY,
        "ActivityType": _ACTIVITY,
        "additionalDetails.additionalInfo": _extra("AdditionalInfo"),
        # Who started an audited change; ingest names that account as the event's user.
        "properties.initiatedBy": "user_name",
        "Initiatedby": "user_name",
    },
    # Google Cloud audit logs and Google Workspace audit logs, under the names of Cloud
    # Logging's export, Elastic's gcp.audit fields and the Reports API. A Reports API
    # record names its application (admin, login) where Cloud Logging names the service
    # (admin.googleapis.com), so both read as the service name.
    "gcp": {
        "gcp.audit.method_name": "event_action",
        "protoPayload.methodName": "event_action",
        "data.protoPayload.methodName": "event_action",
        "protoPayload.serviceName": _GCP_SERVICE,
        "data.protoPayload.serviceName": _GCP_SERVICE,
        "eventService": _GCP_SERVICE,
        "protoPayload.resource.type": _extra("resourceType"),
        "data.protoPayload.resource.type": _extra("resourceType"),
        "protoPayload.logName": _GCP_LOG_NAME,
        "data.protoPayload.logName": _GCP_LOG_NAME,
        "data.protoPayload.authorizationInfo.granted": _extra("permissionsGranted"),
        "protoPayload.authorizationInfo.granted": _extra("permissionsGranted"),
        "eventName": _GWS_EVENT,
        "data.protoPayload.metadata.event.eventName": _GWS_EVENT,
        "protoPayload.metadata.event.eventName": _GWS_EVENT,
        "setting_name": _extra("SETTING_NAME"),
        "new_value": _extra("NEW_VALUE"),
    },
    # CloudTrail fields beyond the shared map, under their record paths. Only the request
    # and response values ingest keeps (see _request_values in saas.py) can match; the bare
    # requestParameters and responseElements read as those kept values, with the request's
    # key names, so text a rule looks for elsewhere in them does not match.
    "aws": {
        "eventType": _extra("eventType"),
        "errorMessage": "message",
        "status": "event_outcome",
        "additionalEventData.MFAUsed": _extra("MFAUsed"),
        "responseElements.ConsoleLogin": _extra("ConsoleLogin"),
        "userIdentity.sessionContext.sessionIssuer.type": _extra("sessionIssuerType"),
        "requestParameters": _AWS_REQUEST,
        "responseElements": _extra("responseValues"),
        "requestParameters.containerDefinitions.command": _extra("containerCommands"),
        **{f"requestParameters.{path}": _aws_value("requestValues", path) for path in _AWS_REQUEST_PATHS},
        **{f"responseElements.{path}": _aws_value("responseValues", path) for path in _AWS_RESPONSE_PATHS},
    },
    # Microsoft 365 Unified Audit Log records, from the Management API or Sentinel's
    # OfficeActivity table. Community rules name the workload eventSource and the activity
    # eventName; for a security alert the activity is the alert's policy name. Only the
    # option values of a compliance cmdlet are kept, so Payload holds the cmdlet, its
    # parameter names and those values.
    "m365": {
        "Operation": "event_action",
        "Workload": _extra("Workload"),
        "eventSource": _extra("Workload"),
        "eventName": _M365_EVENT,
        "status": "event_outcome",
        "ResultStatus": _extra("ResultStatus"),
        "ApplicationId": _extra("ApplicationId"),
        "ObjectId": _extra("ObjectId"),
        "RequestType": _extra("RequestType"),
        "Directionality": _extra("Directionality"),
        "DeliveryAction": _extra("DeliveryAction"),
        "Payload": _extra("Payload"),
    },
    # Kubernetes API server audit events (audit.k8s.io), raw or from Elastic's integration.
    # The object reference is kept in extra; some community rules name its apiGroup bare.
    # responseStatus.code is the HTTP status: the authorization decision is stored apart.
    "kubernetes": {
        "verb": "event_action",
        "objectRef.resource": _extra("k8sResource"),
        "objectRef.subresource": _extra("k8sSubresource"),
        "objectRef.namespace": _extra("k8sNamespace"),
        "objectRef.apiGroup": _extra("k8sApiGroup"),
        "apiGroup": _extra("k8sApiGroup"),
        "requestURI": "url_path",
        "userAgent": "user_agent",
        "responseStatus.code": "CAST(http_status AS VARCHAR)",
        "user.username": "user_name",
        "sourceIPs": "source_ip",
    },
    # GitHub enterprise and organization audit log, from audit log streaming, the REST API
    # or Elastic's GitHub integration.
    "github": {
        "action": "event_action",
        "actor": "user_name",
        "actor_ip": "source_ip",
        "user_agent": "user_agent",
        "org": _extra("org"),
        "business": _extra("business"),
        "repo": _extra("repo"),
        "user": _extra("user"),
        "team": _extra("team"),
        "operation_type": _extra("operation_type"),
        "visibility": _extra("visibility"),
    },
    # Bitbucket Data Center audit log, which ingest reads as Atlassian's (see _PRODUCTS).
    "bitbucket": {
        "auditType.category": _extra("category"),
        "auditType.action": "event_action",
        "auditType.area": _extra("area"),
        "auditType.level": _extra("level"),
        "author.name": "user_name",
        "author.type": _extra("authorType"),
        "source": "source_ip",
        "method": _extra("method"),
    },
    # OpenCanary honeypot events, raw or from Elastic. The log type is the event code.
    "opencanary": {
        "logtype": "event_code",
        "src_host": "source_ip",
        "src_port": "source_port",
        "dst_host": "destination_ip",
        "dst_port": "destination_port",
        "node_id": "host_name",
    },
    # RPC Firewall's own event log. Its call events (3) name the RPC interface and
    # operation; ingest names their unnamed Data values by the firewall's documented order.
    "rpc_firewall": {
        "EventLog": _extra("Channel"),
        "EventID": "event_code",
        "InterfaceUuid": _extra("InterfaceUuid"),
        "OpNum": _extra("OpNum"),
    },
    # Okta System Log, under its own JSON paths.
    "okta": {
        "eventType": "event_action",
        "displayMessage": "message",
        "actor.alternateId": "user_name",
        "client.ipAddress": "source_ip",
        "outcome.result": _extra("result"),
        "outcome.reason": _extra("reason"),
        "legacyEventType": _extra("legacyEventType"),
        "securityContext.isProxy": _extra("isProxy"),
        "debugContext.debugData.behaviors": _extra("behaviors"),
        "debugContext.debugData.requestUri": _extra("requestUri"),
        "debugContext.debugData.logOnlySecurityData": _extra("logOnlySecurityData"),
    },
}
# Fields that hold one value for each item of a list in the log, such as Okta's target
# list, stored in extra as a JSON array under the key given here. A rule value matches
# when any item matches, as Sigma reads a field inside a list.
_LIST_FIELDS: dict[str, dict[str, str]] = {
    "okta": {"target.displayName": "targetDisplayNames"},
    "gcp": {
        "data.protoPayload.authorizationInfo.permission": "permissions",
        "protoPayload.authorizationInfo.permission": "permissions",
    },
    # Pod specs in a request: every hostPath volume and every added capability.
    "kubernetes": {"hostPath": "hostPaths", "capabilities": "capabilities"},
}
# Log sources no export Tracewright reads can carry. SigmaHQ's pim rules check
# riskEventType on Privileged Identity Management alerts, which Microsoft's exports and
# APIs name by alert definition instead, so they are refused rather than left to match
# nothing.
_UNSUPPORTED_SERVICES = {("azure", "pim")}
# Inside the EXISTS that walks a list field, each item is this column.
_LIST_ITEM = "tw_item.v"
# Sigma's azure product covers Entra ID's logs, which ingest labels entra, as well as
# the Azure resource logs it labels azure. Ingest labels Kubernetes audit events k8s, and
# Atlassian Data Center audit logs atlassian, since Bitbucket's look the same as Jira's
# and Confluence's.
_PRODUCTS = {
    "azure": ("azure", "entra"),
    "gcp": ("gcp", "google_workspace"),
    "kubernetes": ("k8s",),
    "bitbucket": ("atlassian",),
}
# Sigma's application products, by the language their logs are written from. Ingest
# stores application error logs as log product application, with the language read from
# their stack frames as service, or text when it could not tell. A rule for a language
# reads logs of that language and logs of unknown language; Sigma's sql product (database
# errors an application logged) reads them all.
_APPLICATION_LANGUAGES = {
    "jvm": "java",
    "spring": "java",
    "velocity": "java",
    "django": "python",
    "python": "python",
    "ruby_on_rails": "ruby",
    "nodejs": "nodejs",
}
_APPLICATION_PRODUCTS = {*_APPLICATION_LANGUAGES, "sql"}
# Sigma's gcp services. Workspace audit logs come straight from the Reports API, stored
# as google_workspace with the application as service, or, for the admin and login logs
# that Workspace shares to Cloud Logging, as gcp audit entries from the application's
# service. Other Google APIs (drive.googleapis.com) log their own calls under the same
# host names, so only those two are read from Cloud Logging.
_GCP_AUDIT_SQL = "(lower(log_product) = 'gcp' AND lower(log_service) = 'audit')"
_GWS_REPORTS_SQL = "(lower(log_product) = 'google_workspace' AND lower(log_service) = ?)"
_GWS_SHARED_SQL = (
    "((lower(log_product) = 'google_workspace' AND lower(log_service) = ?) "
    "OR (lower(log_product) = 'gcp' AND lower(cloud_service) = ?))"
)
_GWS_SHARED_APPLICATIONS = {"admin", "login"}
_GWS_PREFIX = "google_workspace."
# Sigma's m365 product is every Microsoft 365 log, and its services are views of the
# Unified Audit Log: audit is all of it, and the others are the records of one workload.
# Ingest files the log's Entra sign-ins and directory changes under entra, so its
# provider (ual) finds them; Sentinel keeps the log in its OfficeActivity table.
_M365_PRODUCT_SQL = "(lower(log_product) = 'm365' OR lower(event_provider) = 'ual')"
_M365_AUDIT_SQL = (
    "(lower(event_provider) = 'ual' "
    "OR (lower(log_product) = 'm365' AND lower(log_service) IN ('unifiedaudit', 'officeactivity')))"
)
_M365_WORKLOADS = {
    "exchange": "exchange",
    "threat_management": "securitycompliancecenter",
    "threat_detection": "securitycompliancecenter",
}
# A placeholder in a value with expand, as %name%. Names are kept to a plain set so a
# literal percent sign elsewhere in a value is not read as one.
_PLACEHOLDER = re.compile(r"%([A-Za-z0-9_.-]{1,64})%")
# Modifiers that may go with fieldref. The others transform a literal value, which a
# field reference does not have.
_FIELDREF_MODIFIERS = {"fieldref", "contains", "startswith", "endswith", "cased", "all"}
# Modifiers that may go on a keyword list, which has no field to anchor a start, an end
# or a comparison to.
_KEYWORD_MODIFIERS = {"all", "contains", "re", "i", "m", "s", "cased", "windash"}
# Where keywords are searched: the text columns, and the unnamed values of classic Windows
# providers (Exchange, Application), whose message is their escaped EventData XML.
_KEYWORD_SOURCES = (*KEYWORD_COLUMNS, "coalesce(json_extract_string(extra, '$.Data'), '')")
# The dash and slash forms Windows programs accept for a command line switch. Escapes keep
# the en dash, em dash and horizontal bar out of the source text.
_WINDASH = ("-", "/", "\u2013", "\u2014", "\u2015")
_SWITCH = re.compile(r"(?:(?<=\s)|^)[-/](?=\w)")
# DuckDB matches with RE2, which has no lookaround or backreferences.
_RE2_UNSUPPORTED = re.compile(r"\(\?<?[=!]|\(\?>|\\[1-9]")

# Sigma's Windows log source categories, and the channel and event ids each one means.
_WINDOWS_CATEGORIES: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "process_creation": (("sysmon", ("1",)), ("security", ("4688",))),
    "network_connection": (("sysmon", ("3",)),),
    "dns_query": (("sysmon", ("22",)),),
    "image_load": (("sysmon", ("7",)),),
    "driver_load": (("sysmon", ("6",)),),
    "process_access": (("sysmon", ("10",)),),
    "create_remote_thread": (("sysmon", ("8",)),),
    "raw_access_thread": (("sysmon", ("9",)),),
    "file_change": (("sysmon", ("2",)),),
    "file_event": (("sysmon", ("11",)),),
    "file_executable_detected": (("sysmon", ("29",)),),
    "file_delete": (("sysmon", ("23", "26")),),
    "create_stream_hash": (("sysmon", ("15",)),),
    "registry_event": (("sysmon", ("12", "13", "14")),),
    "registry_set": (("sysmon", ("13",)),),
    "pipe_created": (("sysmon", ("17", "18")),),
    "wmi_event": (("sysmon", ("19", "20", "21")),),
    "process_tampering": (("sysmon", ("25",)),),
    "sysmon_status": (("sysmon", ("4", "16")),),
    "sysmon_error": (("sysmon", ("255",)),),
    "ps_script": (("powershell", ("4104",)),),
    "ps_module": (("powershell", ("4103",)),),
    "ps_classic_start": (("powershell", ("400",)),),
    "ps_classic_provider_start": (("powershell", ("600",)),),
}
# Linux rules of these categories are written for Sysmon for Linux, which keeps the
# Windows Sysmon event IDs for the events it has.
_LINUX_CATEGORIES: dict[str, tuple[str, ...]] = {
    "process_creation": ("1",),
    "network_connection": ("3",),
    "file_event": ("11",),
}
# Sigma's file_access category is written for the Microsoft-Windows-Kernel-File ETW
# provider: 10 (NameCreate), 12 (Create, which is also an open) and 30 (CreateNewFile)
# are the events that name the file. A Security 4663 on an object of type File records
# the same thing where a SACL audits the folder, with the path in ObjectName and the
# program in ProcessName, which ingest keeps in the same columns.
_FILE_ACCESS_SQL = (
    "((lower(log_service) = 'kernel-file' AND event_code IN ('10', '12', '30')) "
    "OR (lower(log_service) = 'security' AND event_code = '4663' "
    "AND json_extract_string(extra, '$.ObjectType') = 'File'))"
)
# Sysmon registry events tell a new key, a delete and a rename apart only by EventType.
_REGISTRY_EVENT_TYPES: dict[str, tuple[str, tuple[str, ...]]] = {
    "registry_add": ("12", ("CreateKey",)),
    "registry_delete": ("12", ("DeleteKey", "DeleteValue")),
    "registry_rename": ("14", ("RenameKey",)),
}
_EXTRA_FIELDS = frozenset(SIGMA_EXTRA_FIELDS)
# Windows services ingest keeps under their own name (see WINDOWS_CHANNEL_SERVICES).
# Classic PowerShell is stored with the rest of PowerShell.
_WINDOWS_SERVICES = {service: service for service in WINDOWS_CHANNEL_SERVICES.values()}
_WINDOWS_SERVICES["powershell-classic"] = "powershell"
# SigmaHQ still names the Service Bus client log by its provider in some rules.
_WINDOWS_SERVICES["microsoft-servicebus-client"] = "servicebus-client"

# Linux services that Sigma names by the daemon that writes them. Syslog keeps no
# separate stream per daemon, so each one is the lines its programs wrote to auth or
# syslog files.
_LINUX_PROGRAMS = {
    "sshd": ("sshd", "sshd-session"),
    "cron": ("cron", "crond"),
    "sudo": ("sudo",),
    "vsftpd": ("vsftpd",),
    "clamav": ("clamd", "freshclam", "clamscan", "clamonacc"),
    "guacamole": ("guacd",),
}

# event.category values ingest writes, which Tracewright's own rules may name.
_OWN_CATEGORIES = {
    "authentication",
    "configuration",
    "iam",
    "network",
    "process",
    "file",
    "web",
    "host",
    "cloud",
    "email",
    "session",
    "alert",
    "database",
    "malware",
    "intrusion_detection",
    "package",
    "driver",
    "registry",
    "api",
    "metric",
    "other",
}

_TACTIC = {
    "attack.reconnaissance": "reconnaissance",
    "attack.resource_development": "resource-development",
    "attack.initial_access": "initial-access",
    "attack.execution": "execution",
    "attack.persistence": "persistence",
    "attack.privilege_escalation": "privilege-escalation",
    "attack.defense_evasion": "defense-evasion",
    "attack.credential_access": "credential-access",
    "attack.discovery": "discovery",
    "attack.lateral_movement": "lateral-movement",
    "attack.collection": "collection",
    "attack.command_and_control": "command-and-control",
    "attack.exfiltration": "exfiltration",
    "attack.impact": "impact",
}

# Three-valued results a compiled check can take: true, false, or unknown (SQL NULL).
_T, _F, _N = "T", "F", "N"
_KNOWN = frozenset({_T, _F})
_UNKNOWN = frozenset({_N})


class RuleError(Exception):
    pass


@dataclass
class CompiledRule:
    rule_id: str
    title: str
    level: str
    description: str
    tactics: list[str]
    techniques: list[str]
    where_sql: str
    params: list[Any]
    path: str
    # Set together when the rule is `selection | count() > N` inside a timeframe.
    # timeframe is an interval literal built from a parsed integer, never raw rule text.
    timeframe: str | None = None
    count_op: str | None = None
    count_value: int | None = None
    # Fields the rule names that Tracewright does not keep. Checks on them never match.
    unknown_fields: list[str] = field(default_factory=list)
    # The Sigma `name` correlations refer to the rule by, if it has one.
    name: str = ""
    # False for a rule a correlation refers to, unless that correlation asks to generate
    # it: such a rule only feeds the correlation and raises no alerts of its own.
    standalone: bool = True
    # Set for a correlation rule, which has no SQL of its own.
    correlation: Correlation | None = None


@dataclass
class CorrelationMember:
    rule: CompiledRule
    # For a detection rule: SQL for each group-by field, in group-by order, and for the
    # value field of value_count, value_sum and value_avg. Each is a column or a fixed
    # json_extract_string over a known field name, never rule text.
    group_sql: list[str] = field(default_factory=list)
    value_sql: str | None = None
    # For a correlation: where each group-by field sits in that correlation's group key.
    group_index: list[int] = field(default_factory=list)


@dataclass
class Correlation:
    kind: str
    group_by: list[str]
    seconds: int
    # Every (operator, threshold) pair must hold, so two of them give a range.
    condition: list[tuple[str, float]]
    members: list[CorrelationMember]
    # The plain column behind each group-by field when every detection member reads the
    # same one, used to name the alert's entities.
    group_columns: list[str | None]


@dataclass
class RuleFailure:
    path: str
    title: str
    error: str


@dataclass
class _Name:
    name: str


@dataclass
class _Not:
    item: object


@dataclass
class _And:
    items: list[object]


@dataclass
class _Or:
    items: list[object]


@dataclass
class _Fragment:
    sql: str
    params: list[Any]
    # The values the fragment can take over all rows, used to tell whether a rule can fire.
    outcomes: frozenset[str]


@dataclass
class _Context:
    unknown: list[str] = field(default_factory=list)
    # Linux audit rules name the record's own fields (type, a0, SYSCALL, ...), which the
    # audit reader keeps in extra under those names.
    auditd: bool = False
    # Values for %name% placeholders, from the tuning file. A rule that uses expand on a
    # placeholder with no values fails, as a placeholder left in would match nothing and
    # one read as a wildcard would match everything.
    placeholders: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # The rule's log source product, lowered, for names only one product's rules use.
    product: str = ""

    def note(self, name: str) -> None:
        if name not in self.unknown:
            self.unknown.append(name)


def load_rules(
    directory: Path, placeholders: Mapping[str, tuple[str, ...]] | None = None
) -> tuple[list[CompiledRule], list[RuleFailure]]:
    """Compile every .yml and .yaml file under directory, subdirectories included.

    placeholders gives the values that fill %name% in a value with the expand modifier.
    """
    rules: list[CompiledRule] = []
    failures: list[RuleFailure] = []
    if not directory.is_dir():
        failures.append(RuleFailure(str(directory), "", "rules directory not found"))
        return rules, failures
    paths = sorted(path for path in directory.rglob("*") if path.suffix.lower() in {".yml", ".yaml"})
    if len(paths) > MAX_RULE_FILES:
        failures.append(
            RuleFailure(str(directory), "", f"more than {MAX_RULE_FILES} rule files; only the first were read")
        )
        paths = paths[:MAX_RULE_FILES]
    pending: list[tuple[dict[str, Any], str]] = []
    budget = MAX_RULE_BYTES_TOTAL
    for path in paths:
        try:
            if not path.is_file():
                continue
            size = path.stat().st_size
            if size > MAX_RULE_FILE_BYTES:
                raise RuleError("rule file is too large")
            if size > budget:
                failures.append(
                    RuleFailure(
                        str(path),
                        "",
                        f"rule files exceed {MAX_RULE_BYTES_TOTAL} bytes in all; this and later files were not read",
                    )
                )
                break
            budget -= size
            documents = _read_documents(path)
        except (RuleError, yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
            failures.append(RuleFailure(str(path), "", str(exc)[:300]))
            continue
        for number, document in enumerate(documents, start=1):
            source = str(path) if len(documents) == 1 else f"{path}#{number}"
            if "correlation" in document:
                pending.append((document, source))
                continue
            try:
                rules.append(compile_rule(document, source=source, placeholders=placeholders))
            except RuleError as exc:
                failures.append(RuleFailure(source, "", str(exc)[:300]))
    if pending:
        correlations, failed = link_correlations(pending, rules)
        rules.extend(correlations)
        failures.extend(failed)
    return rules, failures


def _read_rule_text(path: Path) -> str:
    """The text of a rule file, refused past the size limit.

    The size is checked on what is read, not only on what stat reported, so a file that
    grows after the check is still bounded.
    """
    with path.open("rb") as handle:
        data = handle.read(MAX_RULE_FILE_BYTES + 1)
    if len(data) > MAX_RULE_FILE_BYTES:
        raise RuleError("rule file is too large")
    return data.decode("utf-8")


def _read_documents(path: Path) -> list[dict[str, Any]]:
    documents = []
    for document in yaml.safe_load_all(_read_rule_text(path)):
        if document is None:
            continue
        if not isinstance(document, dict):
            raise RuleError("rule file must be a mapping")
        documents.append(document)
        if len(documents) > MAX_RULE_DOCUMENTS:
            raise RuleError(f"rule file has more than {MAX_RULE_DOCUMENTS} documents")
    if not documents:
        raise RuleError("rule file must be a mapping")
    return documents


def compile_rule_file(path: Path) -> CompiledRule:
    raw = yaml.safe_load(_read_rule_text(path))
    if not isinstance(raw, dict):
        raise RuleError("rule file must be a mapping")
    return compile_rule(raw, source=str(path))


def compile_rule(
    raw: dict[str, Any], source: str = "", placeholders: Mapping[str, tuple[str, ...]] | None = None
) -> CompiledRule:
    title = str(raw.get("title") or "untitled rule")
    detection = raw.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError(f"{title}: detection.condition is required")
    selections = {key: value for key, value in detection.items() if key not in {"condition", "timeframe"}}
    if not selections:
        raise RuleError(f"{title}: no selections")
    if not isinstance(detection["condition"], str):
        raise RuleError(f"{title}: condition must be one expression")
    condition = detection["condition"].strip()
    count = _COUNT.fullmatch(condition)
    expr, pipe, tail = condition.rpartition("|")
    aggregation = _AGGREGATION.fullmatch(tail) if pipe else None
    if aggregation is not None and not (count is not None and "timeframe" in detection):
        return _compile_aggregation(raw, title, source, placeholders, expr.strip(), aggregation)
    timeframe = _timeframe_interval(title, detection.get("timeframe")) if "timeframe" in detection else None
    if timeframe is not None and count is None:
        raise RuleError(f"{title}: timeframe requires one selection and count()")
    if count is not None and timeframe is None:
        raise RuleError(f"{title}: count() requires a timeframe")
    tactics, techniques = _tags(raw.get("tags") or [])
    level = _level(raw.get("level"))
    logsource = raw.get("logsource") or {}
    source_sql, source_params = _logsource_sql(title, logsource)
    product = str(logsource.get("product") or "").lower() if isinstance(logsource, dict) else ""
    context = _Context(auditd=_is_auditd_source(logsource), placeholders=placeholders or {}, product=product)
    try:
        if count is not None and timeframe is not None:
            sel_name = count.group("sel")
            if sel_name not in selections:
                raise RuleError(f"unknown selection {sel_name}")
            fragment = _selection_sql(sel_name, selections[sel_name], context)
            count_value = int(count.group("n"))
            if count_value > 1_000_000:
                raise RuleError("count threshold is too large")
        else:
            fragments = {name: _selection_sql(name, body, context) for name, body in selections.items()}
            tree = _parse_condition(condition, list(selections))
            fragment = _emit(tree, fragments)
    except RuleError as exc:
        raise RuleError(f"{title}: {exc}") from exc
    try:
        name = _rule_name(raw.get("name"))
    except RuleError as exc:
        raise RuleError(f"{title}: {exc}") from exc
    if _T not in fragment.outcomes:
        names = ", ".join(context.unknown[:8])
        raise RuleError(f"{title}: unknown field; the rule can only match on fields Tracewright does not keep: {names}")
    where = f"({source_sql}) AND ({fragment.sql})" if source_sql else fragment.sql
    rule = CompiledRule(
        rule_id=str(raw.get("id") or title),
        title=title,
        level=level,
        description=str(raw.get("description") or "").strip(),
        tactics=tactics,
        techniques=techniques,
        where_sql=where,
        params=[*source_params, *fragment.params],
        path=source,
        unknown_fields=list(context.unknown),
        name=name,
    )
    if count is not None and timeframe is not None:
        rule.timeframe = timeframe
        rule.count_op = _COUNT_OPS[count.group("op")]
        rule.count_value = count_value
    return rule


def _compile_aggregation(
    raw: dict[str, Any],
    title: str,
    source: str,
    placeholders: Mapping[str, tuple[str, ...]] | None,
    expr: str,
    aggregation: re.Match[str],
) -> CompiledRule:
    """Run an older Sigma aggregation as the correlation it describes.

    The condition before the pipe becomes a hidden rule that raises no alerts of its own,
    and the aggregation becomes a correlation over it: count() is event_count, count(F)
    counts distinct values of F, and sum, avg, min and max read F as a number. Without a
    timeframe Sigma means the whole search, so the window is the longest one allowed.
    """
    fn = aggregation.group("fn").lower()
    value_field = aggregation.group("field")
    if fn != "count" and value_field is None:
        raise RuleError(f"{title}: {fn}() needs a field")
    kind = {
        "count": "value_count" if value_field else "event_count",
        "sum": "value_sum",
        "avg": "value_avg",
        "min": "value_min",
        "max": "value_max",
    }[fn]
    detection = dict(raw["detection"])
    timespan = detection.pop("timeframe", None)
    detection["condition"] = expr
    if not expr:
        raise RuleError(f"{title}: an aggregation needs a condition before the pipe")
    if "|" in expr:
        raise RuleError(f"{title}: a condition takes one aggregation")
    rule_id = str(raw.get("id") or title)
    base = compile_rule({**raw, "id": f"{rule_id}:events", "name": None, "detection": detection}, source, placeholders)
    base.standalone = False
    threshold = float(aggregation.group("n"))
    condition: dict[str, Any] = {_AGGREGATION_OPS[aggregation.group("op")]: threshold}
    if value_field:
        condition["field"] = value_field
    by = aggregation.group("by")
    body: dict[str, Any] = {
        "type": kind,
        "rules": [base.rule_id],
        "group-by": [by] if by else [],
        "timespan": timespan if timespan is not None else f"{MAX_TIMESPAN_SECONDS // 86400}d",
        "condition": condition,
    }
    synthetic = {key: raw.get(key) for key in ("id", "title", "level", "description", "tags", "name")}
    synthetic["correlation"] = body
    try:
        rule = _compile_correlation(synthetic, title, source, lambda _ref: base, aggregation_kinds=True)
    except RuleError as exc:
        raise RuleError(f"{title}: {exc}") from exc
    rule.unknown_fields = list(base.unknown_fields)
    return rule


def _rule_name(value: object) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or not _FIELD_NAME.fullmatch(value):
        raise RuleError("name must be letters, digits, dots, dashes or underscores")
    return value


def link_correlations(
    pending: list[tuple[dict[str, Any], str]], rules: list[CompiledRule]
) -> tuple[list[CompiledRule], list[RuleFailure]]:
    """Compile correlation rules against the detection rules loaded beside them.

    A correlation refers to rules by `name` or `id`, and may refer to another correlation.
    Rules it refers to feed it and raise no alerts of their own unless it sets generate.
    """
    known: dict[str, CompiledRule] = {}
    for rule in rules:
        for ref in (rule.name, rule.rule_id):
            if ref:
                known.setdefault(ref, rule)
    waiting: dict[str, int] = {}
    for index, (raw, _source) in enumerate(pending):
        for key in ("name", "id"):
            if isinstance(raw.get(key), str) and raw[key]:
                waiting.setdefault(raw[key], index)
    done: dict[int, CompiledRule] = {}
    errors: dict[int, str] = {}
    generated: set[int] = set()
    referenced: set[int] = set()

    def resolve(ref: str, stack: tuple[int, ...]) -> CompiledRule:
        if ref in waiting:
            return build(waiting[ref], stack)
        if ref in known:
            return known[ref]
        raise RuleError(f"unknown rule {ref[:80]!r}")

    def build(index: int, stack: tuple[int, ...]) -> CompiledRule:
        if index in done:
            return done[index]
        if index in errors:
            raise RuleError(f"refers to a correlation that failed to load: {errors[index]}")
        if index in stack:
            raise RuleError("correlations refer to each other in a loop")
        if len(stack) >= MAX_CHAIN_DEPTH:
            raise RuleError(f"correlations are chained more than {MAX_CHAIN_DEPTH} deep")
        raw, source = pending[index]
        try:
            compiled = compile_correlation(raw, source, lambda ref: resolve(ref, (*stack, index)))
        except RuleError as exc:
            errors[index] = str(exc)[:300]
            raise
        done[index] = compiled
        return compiled

    failures: list[RuleFailure] = []
    for index, (_raw, source) in enumerate(pending):
        try:
            build(index, ())
        except RuleError:
            failures.append(RuleFailure(source, "", errors.get(index, "correlation failed to load")))
    for index, compiled in done.items():
        if compiled.correlation is None:
            continue
        raw = pending[index][0]
        generate = raw.get("generate") is True or _correlation_body(raw).get("generate") is True
        for member in compiled.correlation.members:
            referenced.add(id(member.rule))
            if generate:
                generated.add(id(member.rule))
    for rule in [*rules, *done.values()]:
        if id(rule) in referenced and id(rule) not in generated:
            rule.standalone = False
    return [done[index] for index in sorted(done)], failures


def _correlation_body(raw: dict[str, Any]) -> dict[str, Any]:
    body = raw.get("correlation")
    return body if isinstance(body, dict) else {}


def compile_correlation(raw: dict[str, Any], source: str, resolve: Callable[[str], CompiledRule]) -> CompiledRule:
    title = str(raw.get("title") or "untitled correlation")
    try:
        return _compile_correlation(raw, title, source, resolve)
    except RuleError as exc:
        raise RuleError(f"{title}: {exc}") from exc


def _compile_correlation(
    raw: dict[str, Any],
    title: str,
    source: str,
    resolve: Callable[[str], CompiledRule],
    aggregation_kinds: bool = False,
) -> CompiledRule:
    body = raw.get("correlation")
    if not isinstance(body, dict):
        raise RuleError("correlation must be a mapping")
    kind = body.get("type")
    if not (kind in CORRELATION_TYPES or (aggregation_kinds and kind in _AGGREGATION_KINDS)):
        raise RuleError(f"correlation type must be one of {', '.join(CORRELATION_TYPES)}")
    refs = body.get("rules")
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, list) or not refs or not all(isinstance(ref, str) and ref for ref in refs):
        raise RuleError("correlation rules must be a list of rule names or ids")
    if len(refs) > MAX_CORRELATION_RULES:
        raise RuleError(f"a correlation can refer to at most {MAX_CORRELATION_RULES} rules")
    if len(set(refs)) != len(refs):
        raise RuleError("a correlation refers to the same rule twice")
    if kind in {"temporal", "temporal_ordered"} and len(refs) < 2:
        raise RuleError(f"{kind} needs at least two rules")
    group_by = body.get("group-by") or []
    if isinstance(group_by, str):
        group_by = [group_by]
    if not isinstance(group_by, list) or not all(isinstance(name, str) for name in group_by):
        raise RuleError("group-by must be a list of field names")
    if len(group_by) > MAX_GROUP_BY:
        raise RuleError(f"group-by takes at most {MAX_GROUP_BY} fields")
    for name in group_by:
        if not _FIELD_NAME.fullmatch(name):
            raise RuleError(f"group-by field {name[:60]!r} is not a field name")
    seconds = _timespan_seconds(body)
    aliases = _aliases(body.get("aliases"))
    condition, value_field = _correlation_condition(kind, body.get("condition"), len(refs))
    generate = raw.get("generate", body.get("generate", False))
    if not isinstance(generate, bool):
        raise RuleError("generate must be true or false")
    members: list[CorrelationMember] = []
    columns: list[set[str | None]] = [set() for _ in group_by]
    for ref in refs:
        rule = resolve(ref)
        if rule.timeframe is not None:
            raise RuleError(f"rule {ref[:80]!r} uses count(); refer to a rule without an aggregation")
        names = {ref, rule.name, rule.rule_id} - {""}

        def field_for(name: str, names: set[str] = names) -> str:
            mapped = aliases.get(name, {})
            for candidate in names:
                if candidate in mapped:
                    return mapped[candidate]
            return name

        if rule.correlation is not None:
            if kind in _VALUE_CORRELATIONS:
                raise RuleError(f"{kind} cannot read a field from correlation {ref[:80]!r}")
            inner = rule.correlation.group_by
            index = []
            for position, name in enumerate(group_by):
                wanted = field_for(name)
                if wanted not in inner:
                    raise RuleError(f"group-by field {wanted[:60]!r} is not one correlation {ref[:80]!r} groups by")
                index.append(inner.index(wanted))
                columns[position].add(rule.correlation.group_columns[inner.index(wanted)])
            members.append(CorrelationMember(rule=rule, group_index=index))
            continue
        context = _Context()
        group_sql = []
        for position, name in enumerate(group_by):
            column = _column(field_for(name), context)
            if column is None:
                raise RuleError(f"group-by field {field_for(name)[:60]!r} is not kept by Tracewright")
            group_sql.append(column)
            columns[position].add(column)
        value_sql = None
        if value_field is not None:
            value_sql = _column(field_for(value_field), context)
            if value_sql is None:
                raise RuleError(f"field {field_for(value_field)[:60]!r} is not kept by Tracewright")
        members.append(CorrelationMember(rule=rule, group_sql=group_sql, value_sql=value_sql))
    group_columns = [next(iter(found)) if len(found) == 1 else None for found in columns]
    tactics, techniques = _tags(raw.get("tags") or [])
    return CompiledRule(
        rule_id=str(raw.get("id") or title),
        title=title,
        level=_level(raw.get("level")),
        description=str(raw.get("description") or "").strip(),
        tactics=tactics,
        techniques=techniques,
        where_sql="",
        params=[],
        path=source,
        name=_rule_name(raw.get("name")),
        correlation=Correlation(
            kind=kind,
            group_by=list(group_by),
            seconds=seconds,
            condition=condition,
            members=members,
            group_columns=group_columns,
        ),
    )


def _timespan_seconds(body: dict[str, Any]) -> int:
    # The specification names it timespan; early drafts and some tools wrote timeframe.
    spans = [body[key] for key in ("timespan", "timeframe") if key in body]
    if not spans:
        raise RuleError("timespan is required")
    if len(spans) == 2 and spans[0] != spans[1]:
        raise RuleError("timespan and timeframe disagree")
    value = spans[0]
    match = _TIMEFRAME.fullmatch(value.strip()) if isinstance(value, str) else None
    if match is None:
        raise RuleError("timespan must be a duration such as 5m")
    seconds = int(match.group("n")) * _TIMEFRAME_UNIT[match.group("unit").lower()]
    if seconds < 1 or seconds > MAX_TIMESPAN_SECONDS:
        raise RuleError("timespan must be between 1 second and 30 days")
    return seconds


def _aliases(value: object) -> dict[str, dict[str, str]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise RuleError("aliases must map an alias to a field for each rule")
    aliases: dict[str, dict[str, str]] = {}
    for alias, mapping in value.items():
        if not isinstance(alias, str) or not isinstance(mapping, dict):
            raise RuleError("aliases must map an alias to a field for each rule")
        fields: dict[str, str] = {}
        for rule_name, field_name in mapping.items():
            if not isinstance(rule_name, str) or not isinstance(field_name, str):
                raise RuleError(f"alias {alias[:60]!r} must map rule names to field names")
            fields[rule_name] = field_name
        aliases[alias] = fields
    return aliases


def _correlation_condition(kind: str, value: object, rule_count: int) -> tuple[list[tuple[str, float]], str | None]:
    if value is None:
        if kind in {"temporal", "temporal_ordered"}:
            # Every referenced rule must have matched.
            return [("gte", float(rule_count))], None
        raise RuleError(f"{kind} needs a condition")
    if not isinstance(value, dict):
        raise RuleError("condition must map an operator such as gte to a number")
    if kind == "temporal_ordered":
        raise RuleError("temporal_ordered takes no condition: every rule must match, in order")
    field_name = value.get("field")
    if kind in _VALUE_CORRELATIONS:
        if not isinstance(field_name, str) or not _FIELD_NAME.fullmatch(field_name):
            raise RuleError(f"{kind} needs condition.field")
    elif field_name is not None:
        raise RuleError(f"{kind} takes no condition.field")
    return _condition_pairs(value), field_name if kind in _VALUE_CORRELATIONS else None


def parse_timespan(value: object) -> int:
    """Seconds in a correlation timespan such as 10m, as a tuning file gives it."""
    return _timespan_seconds({"timespan": value})


def parse_threshold(value: object) -> list[tuple[str, float]]:
    """Operator and threshold pairs such as {gte: 12}, as a tuning file gives them.

    The field a value_* correlation counts stays the rule's own: a tuning file changes
    how many, not what is counted.
    """
    if not isinstance(value, dict):
        raise RuleError("condition must map an operator such as gte to a number")
    if "field" in value:
        raise RuleError("condition.field comes from the rule and cannot be changed")
    return _condition_pairs(value)


def _condition_pairs(value: dict[Any, Any]) -> list[tuple[str, float]]:
    pairs: list[tuple[str, float]] = []
    for op, threshold in value.items():
        if op == "field":
            continue
        if op not in _CONDITION_OPS:
            raise RuleError(f"condition operator must be one of {', '.join(_CONDITION_OPS)}")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise RuleError(f"condition {op} needs a number")
        if not abs(float(threshold)) <= 1e12:
            raise RuleError(f"condition {op} is out of range")
        pairs.append((op, float(threshold)))
    if not pairs:
        raise RuleError("condition needs an operator such as gte")
    return pairs


def _level(value: object) -> str:
    level = str(value or "medium").lower()
    if level not in {"critical", "high", "medium", "low", "informational"}:
        level = "medium"
    if level == "informational":
        return "info"
    return level


def _timeframe_interval(title: str, value: object) -> str:
    if not isinstance(value, str):
        raise RuleError(f"{title}: timeframe must be a duration such as 5m")
    match = _TIMEFRAME.fullmatch(value.strip())
    if match is None:
        raise RuleError(f"{title}: timeframe must be a duration such as 5m")
    amount = int(match.group("n"))
    if amount < 1 or amount > 100_000:
        raise RuleError(f"{title}: timeframe is out of range")
    seconds = amount * _TIMEFRAME_UNIT[match.group("unit").lower()]
    return f"{seconds} seconds"


def _tags(tags: object) -> tuple[list[str], list[str]]:
    tactics: list[str] = []
    techniques: list[str] = []
    if not isinstance(tags, list):
        return tactics, techniques
    for tag in tags:
        text = str(tag).strip().lower()
        if text in _TACTIC and _TACTIC[text] not in tactics:
            tactics.append(_TACTIC[text])
        elif text.startswith("attack.t") and len(text) > 8:
            technique = text.split(".", 1)[1].upper()
            if technique not in techniques:
                techniques.append(technique)
    return tactics, techniques


def _logsource_sql(title: str, logsource: object) -> tuple[str, list[Any]]:
    """Restrict a rule to the events its log source names.

    A log source Tracewright cannot tell apart is rejected rather than compiled to a
    clause that silently matches nothing, so the rule shows up as unsupported.
    """
    if not isinstance(logsource, dict):
        return "", []
    clauses: list[str] = []
    params: list[Any] = []
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()
    category = str(logsource.get("category") or "").lower()
    if product == "m365":
        clauses.append(_M365_PRODUCT_SQL)
    elif product in _APPLICATION_PRODUCTS:
        clauses.append("lower(log_product) = 'application'")
        if product in _APPLICATION_LANGUAGES:
            clauses.append("lower(log_service) IN (?, 'text')")
            params.append(_APPLICATION_LANGUAGES[product])
    elif product == "rpc_firewall":
        # The firewall writes to its own Windows event log, which ingest stores as rpcfw.
        clauses.append("(lower(log_product) = 'windows' AND lower(log_service) = 'rpcfw')")
    elif product in _PRODUCTS:
        names = _PRODUCTS[product]
        clauses.append(f"lower(log_product) IN ({', '.join('?' for _ in names)})")
        params.extend(names)
    elif product:
        clauses.append("lower(log_product) = ?")
        params.append(product)
    if service:
        if (product, service) in _UNSUPPORTED_SERVICES:
            raise RuleError(f"{title}: unsupported log source {product}/{service}")
        if product == "windows":
            if service not in _WINDOWS_SERVICES:
                raise RuleError(f"{title}: unsupported log source windows/{service}")
            service = _WINDOWS_SERVICES[service]
        if product == "m365":
            if service != "audit" and service not in _M365_WORKLOADS:
                raise RuleError(f"{title}: unsupported log source m365/{service}")
            clauses.append(_M365_AUDIT_SQL)
            if service in _M365_WORKLOADS:
                clauses.append("lower(json_extract_string(extra, '$.\"Workload\"')) = ?")
                params.append(_M365_WORKLOADS[service])
        elif product == "gcp":
            if service == "gcp.audit":
                clauses.append(_GCP_AUDIT_SQL)
            elif service.startswith(_GWS_PREFIX) and re.fullmatch(r"[a-z_]{1,40}", service[len(_GWS_PREFIX) :]):
                application = service[len(_GWS_PREFIX) :]
                if application in _GWS_SHARED_APPLICATIONS:
                    clauses.append(_GWS_SHARED_SQL)
                    params.extend([application, f"{application}.googleapis.com"])
                else:
                    clauses.append(_GWS_REPORTS_SQL)
                    params.append(application)
            else:
                raise RuleError(f"{title}: unsupported log source gcp/{service}")
        elif product == "linux" and service in _LINUX_PROGRAMS:
            programs = _LINUX_PROGRAMS[service]
            marks = ", ".join("?" for _ in programs)
            clauses.append(f"(lower(log_service) IN ('auth', 'syslog') AND lower(process_name) IN ({marks}))")
            params.extend(programs)
        elif product == "linux" and service == "syslog":
            # Sigma's syslog is every message a syslog daemon took in, auth lines included.
            clauses.append("lower(log_service) IN ('auth', 'syslog')")
        else:
            clauses.append("lower(log_service) = ?")
            params.append(service)
    if category:
        if category == "application" and (
            product in {"kubernetes", "opencanary", "rpc_firewall"} or product in _APPLICATION_PRODUCTS
        ):
            # SigmaHQ adds this category to some Kubernetes audit rules, to its OpenCanary
            # and RPC Firewall rules and to its application log rules; the product already
            # names the log, so it narrows nothing.
            pass
        elif product == "linux" and category in _LINUX_CATEGORIES:
            codes = _LINUX_CATEGORIES[category]
            marks = ", ".join("?" for _ in codes)
            clauses.append(f"(lower(log_service) = 'sysmon' AND event_code IN ({marks}))")
            params.extend(codes)
        elif category in _WINDOWS_CATEGORIES:
            if product not in {"", "windows"}:
                raise RuleError(f"{title}: unsupported log source {product}/{category}")
            sources: list[str] = []
            for channel, codes in _WINDOWS_CATEGORIES[category]:
                marks = ", ".join("?" for _ in codes)
                sources.append(f"(lower(log_service) = ? AND event_code IN ({marks}))")
                params.extend([channel, *codes])
            clauses.append("(" + " OR ".join(sources) + ")")
        elif category == "file_access":
            if product not in {"", "windows"}:
                raise RuleError(f"{title}: unsupported log source {product}/{category}")
            clauses.append(_FILE_ACCESS_SQL)
        elif category in _REGISTRY_EVENT_TYPES:
            if product not in {"", "windows"}:
                raise RuleError(f"{title}: unsupported log source {product}/{category}")
            code, kinds = _REGISTRY_EVENT_TYPES[category]
            marks = ", ".join("?" for _ in kinds)
            clauses.append(
                "lower(log_service) = 'sysmon' AND event_code = ? "
                f"AND json_extract_string(extra, '$.EventType') IN ({marks})"
            )
            params.extend([code, *kinds])
        elif category in _OWN_CATEGORIES:
            clauses.append("lower(event_category) = ?")
            params.append(category)
        else:
            raise RuleError(f"{title}: unsupported log source category {category}")
    return " AND ".join(clauses), params


def _selection_sql(name: str, body: object, context: _Context) -> _Fragment:
    if isinstance(body, list):
        if body and all(isinstance(item, dict) for item in body):
            # A list of mappings matches when any one of them does.
            return _any_of([_mapping_sql(name, item, context) for item in body])
        if not body or not all(isinstance(item, (str, int, float)) and not isinstance(item, bool) for item in body):
            raise RuleError(f"selection {name} has an unsupported list")
        return _keywords_sql([str(item) for item in body])
    if isinstance(body, str):
        return _keywords_sql([body])
    return _mapping_sql(name, body, context)


def _mapping_sql(name: str, body: object, context: _Context) -> _Fragment:
    if not isinstance(body, dict) or not body:
        raise RuleError(f"selection {name} must be a mapping or keyword list")
    parts: list[_Fragment] = []
    for key, value in body.items():
        parts.append(_field_sql(str(key), value, context))
    return _all_of(parts)


def _keywords_sql(words: list[str]) -> _Fragment:
    clauses: list[str] = []
    params: list[Any] = []
    for word in words:
        pattern = "%" + _sigma_pattern(word)[1] + "%"
        per_column = " OR ".join(f"{column} ILIKE ? ESCAPE '\\'" for column in _KEYWORD_SOURCES)
        clauses.append(f"({per_column})")
        params.extend([pattern] * len(_KEYWORD_SOURCES))
    if len(clauses) == 1:
        return _Fragment(clauses[0], params, _KNOWN)
    return _Fragment("(" + " OR ".join(clauses) + ")", params, _KNOWN)


def _is_auditd_source(logsource: object) -> bool:
    if not isinstance(logsource, dict):
        return False
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()
    return product == "linux" and service == "auditd"


# An audit field name as auditd writes it. The pattern admits no quote, so a name from rule
# text is safe inside the JSON path.
_AUDITD_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}")


def _column(field_name: str, context: _Context) -> str | None:
    if not _FIELD_NAME.fullmatch(field_name):
        raise RuleError(f"unknown field {field_name[:60]!r}")
    if context.auditd and _AUDITD_FIELD.fullmatch(field_name):
        return f"json_extract_string(extra, '$.\"{field_name}\"')"
    column = (
        _SOURCE_FIELDS.get(context.product, {}).get(field_name)
        or FIELD_MAP.get(field_name)
        or SIGMA_FIELD_MAP.get(field_name)
    )
    if column is None and field_name in _EXTRA_FIELDS:
        # The name comes from a fixed list, never from rule text, so it is safe in SQL.
        column = f"json_extract_string(extra, '$.\"{field_name}\"')"
    if column is None and field_name in SIGMA_EXTRA_ALIASES:
        # The stored key also comes from a fixed list.
        column = f"json_extract_string(extra, '$.\"{SIGMA_EXTRA_ALIASES[field_name]}\"')"
    if column is None:
        context.note(field_name)
    return column


def _field_sql(key: str, value: object, context: _Context) -> _Fragment:
    field_name, modifiers = _split_field(key)
    unknown = [name for name in modifiers if name not in _KNOWN_MODIFIERS]
    if unknown:
        raise RuleError(f"unsupported modifier {unknown[0]}")
    if not field_name:
        words = value if isinstance(value, list) else [value]
        if not words:
            raise RuleError("keyword list has no values")
        return _keyword_modified_sql(words, modifiers)
    listed = _LIST_FIELDS.get(context.product, {}).get(field_name)
    if listed is not None and {"fieldref", "exists", "cidr"} & set(modifiers):
        raise RuleError(f"field {field_name} holds a list; fieldref, exists and cidr are not supported on it")
    column = _LIST_ITEM if listed is not None else _column(field_name, context)
    matches = [name for name in modifiers if name in _MATCH_MODIFIERS]
    if len(matches) > 1:
        raise RuleError(f"field {field_name} has more than one match modifier")
    match = matches[0] if matches else "equals"
    if {"i", "m", "s"} & set(modifiers) and match != "re":
        raise RuleError(f"field {field_name}: i, m and s apply only to re")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise RuleError(f"field {key} has no values")
    # Each value of the rule becomes its alternatives: itself, or with expand one string
    # per combination of placeholder values. Alternatives of one value are joined by OR,
    # so all still needs every value of the rule to match.
    groups: list[list[object]] = [[item] for item in values]
    if "expand" in modifiers:
        if {"fieldref", "exists"} & set(modifiers):
            raise RuleError(f"field {field_name}: expand cannot go with fieldref or exists")
        groups = [_fill_placeholders(item, context.placeholders) for item in values]
        modifiers = [name for name in modifiers if name != "expand"]
        values = [item for group in groups for item in group]
    if "fieldref" in modifiers:
        return _fieldref_sql(field_name, column, match, modifiers, values, context)
    if "exists" in modifiers:
        if len(values) != 1 or not isinstance(values[0], bool):
            raise RuleError(f"field {field_name}: exists takes true or false")
        if column is None:
            return _Fragment("CAST(NULL AS BOOLEAN)", [], _UNKNOWN)
        present = f"({column} IS NOT NULL AND CAST({column} AS VARCHAR) <> '')"
        return _Fragment(present if values[0] else f"NOT {present}", [], _KNOWN)
    if column is None:
        # Still check the values, so a broken rule is reported whatever fields it names.
        for item in values:
            _expand_value(item, modifiers)
        return _Fragment("CAST(NULL AS BOOLEAN)", [], _UNKNOWN)
    transforms = {"all", "windash", "base64", "base64offset", *_ENCODINGS}
    if match == "cidr" and not transforms & set(modifiers):
        # One parse of the address for every network listed, see networks_predicate.
        networks = [_cidr_network(str(item)) for item in values if item is not None]
        if len(networks) != len(values):
            raise RuleError("null cannot be used with cidr")
        if len(networks) > MAX_NETWORKS:
            raise RuleError(f"field {field_name} lists more than {MAX_NETWORKS} networks")
        return _Fragment(networks_predicate(column, networks), [], _KNOWN)
    joiner = " AND " if "all" in modifiers else " OR "
    parts: list[str] = []
    params: list[Any] = []
    for group in groups:
        variants = list(dict.fromkeys(variant for item in group for variant in _expand_value(item, modifiers)))
        if len(variants) > _MAX_VALUES:
            raise RuleError("value expands to too many alternatives")
        sqls: list[str] = []
        for variant in variants:
            sql, bound = _predicate(column, match, variant, modifiers)
            sqls.append(sql)
            params.extend(bound)
        part = sqls[0] if len(sqls) == 1 else "(" + " OR ".join(sqls) + ")"
        if listed is not None:
            # Each rule value matches when any item of the list does, so all still needs
            # every value to match some item. The key comes from _LIST_FIELDS, never from
            # rule text. A missing list has no items and matches no value.
            items = f"coalesce(json_extract_string(extra, '$.\"{listed}\"[*]'), CAST([] AS VARCHAR[]))"
            part = f"EXISTS (SELECT 1 FROM unnest({items}) AS tw_item(v) WHERE {part})"
        parts.append(part)
    return _Fragment(joiner.join(f"({part})" for part in parts), params, _KNOWN)


def _fieldref_sql(
    field_name: str, column: str | None, match: str, modifiers: list[str], values: list[object], context: _Context
) -> _Fragment:
    """Compare one field with another field of the same record.

    Each value names the other field. As with literal values, the comparison ignores
    case unless cased is given. An empty or missing value on either side never matches,
    so two fields that are both blank are not taken as equal.
    """
    other = sorted(set(modifiers) - _FIELDREF_MODIFIERS)
    if other:
        raise RuleError(f"field {field_name}: fieldref cannot be combined with {other[0]}")
    if len(values) > _MAX_VALUES:
        raise RuleError(f"field {field_name} lists more than {_MAX_VALUES} field references")
    references: list[str | None] = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise RuleError(f"field {field_name}: fieldref takes field names")
        references.append(_column(item.strip(), context))
    known = [reference for reference in references if reference is not None]
    if column is None or len(known) != len(references):
        return _Fragment("CAST(NULL AS BOOLEAN)", [], _UNKNOWN)
    cased = "cased" in modifiers
    left = _fieldref_text(column, cased)
    parts: list[str] = []
    for reference in known:
        right = _fieldref_text(reference, cased)
        if match == "contains":
            compare = f"contains({left}, {right})"
        elif match == "startswith":
            compare = f"starts_with({left}, {right})"
        elif match == "endswith":
            compare = f"ends_with({left}, {right})"
        else:
            compare = f"{left} = {right}"
        parts.append(f"({left} <> '' AND {right} <> '' AND {compare})")
    joiner = " AND " if "all" in modifiers else " OR "
    return _Fragment("(" + joiner.join(parts) + ")", [], _KNOWN)


def _fieldref_text(column: str, cased: bool) -> str:
    # Columns come from the fixed field maps, never from rule text.
    text = f"coalesce(CAST({column} AS VARCHAR), '')"
    return text if cased else f"lower({text})"


def _keyword_modified_sql(values: list[object], modifiers: list[str]) -> _Fragment:
    """A keyword list with modifiers, written as a key with no field name ('|all': [...]).

    Plain keyword lists match when any word appears. all needs every word, re takes
    patterns instead of words, and cased and windash work as they do on a field.
    """
    other = sorted(set(modifiers) - _KEYWORD_MODIFIERS)
    if other:
        raise RuleError(f"keyword list: {other[0]} is not supported on keywords")
    match = "re" if "re" in modifiers else "contains"
    if {"i", "m", "s"} & set(modifiers) and match != "re":
        raise RuleError("keyword list: i, m and s apply only to re")
    if len(values) > _MAX_VALUES:
        raise RuleError(f"keyword list has more than {_MAX_VALUES} values")
    parts: list[str] = []
    params: list[Any] = []
    for item in values:
        if isinstance(item, bool):
            raise RuleError("keyword list: values must be text or numbers")
        sqls: list[str] = []
        for variant in _expand_value(item, modifiers):
            for source in _KEYWORD_SOURCES:
                sql, bound = _predicate(source, match, variant, modifiers)
                sqls.append(sql)
                params.extend(bound)
        parts.append("(" + " OR ".join(sqls) + ")")
    joiner = " AND " if "all" in modifiers else " OR "
    return _Fragment("(" + joiner.join(parts) + ")", params, _KNOWN)


def _split_field(key: str) -> tuple[str, list[str]]:
    parts = [part.strip() for part in key.split("|")]
    if not parts or (not parts[0] and len(parts) == 1) or any(not part for part in parts[1:]):
        raise RuleError("empty field name or modifier")
    return parts[0], [part.lower() for part in parts[1:]]


@dataclass(frozen=True)
class _Literal:
    """A value after encoding modifiers. Wildcards in it are plain characters."""

    text: str


def _fill_placeholders(value: object, placeholders: Mapping[str, tuple[str, ...]]) -> list[object]:
    """The strings a value with expand stands for: one per combination of the values of
    the placeholders in it. A value with no placeholder stands for itself."""
    if not isinstance(value, str):
        raise RuleError("expand needs a string value")
    names = list(dict.fromkeys(_PLACEHOLDER.findall(value)))
    missing = [name for name in names if not placeholders.get(name)]
    if missing:
        listed = ", ".join(f"%{name}%" for name in missing[:8])
        raise RuleError(f"placeholder {listed} has no values; list them under placeholders in the tuning file")
    total = 1
    for name in names:
        total *= len(placeholders[name])
        if total > _MAX_VALUES:
            raise RuleError("value expands to too many alternatives")
    filled: list[object] = []
    for combination in itertools.product(*(placeholders[name] for name in names)):
        # One pass, so a placeholder value that itself reads %name% is kept as written.
        filled.append(_fill_once(value, dict(zip(names, combination, strict=True))))
    return list(dict.fromkeys(filled))


def _fill_once(value: str, chosen: dict[str, str]) -> str:
    def pick(match: re.Match[str]) -> str:
        return chosen[match.group(1)]

    return _PLACEHOLDER.sub(pick, value)


def _expand_value(value: object, modifiers: list[str]) -> list[object]:
    """Apply windash and the encoding modifiers, in the order the rule gives them."""
    if value is None:
        if any(name in modifiers for name in ("windash", "base64", "base64offset", *_ENCODINGS)):
            raise RuleError("null cannot be encoded")
        return [None]
    if isinstance(value, (dict, list)):
        raise RuleError("a field value must be a string or number")
    current: list[object] = [value]
    encoding = "utf-8"
    for name in modifiers:
        if name == "windash":
            current = [variant for item in current for variant in _windash(item)]
        elif name in _ENCODINGS:
            encoding = _ENCODINGS[name]
        elif name in {"base64", "base64offset"}:
            encoded: list[object] = []
            for item in current:
                text = item.text if isinstance(item, _Literal) else _plain(item)
                data = text.encode(encoding)
                if name == "base64":
                    encoded.append(_Literal(base64.b64encode(data).decode("ascii")))
                else:
                    encoded.extend(_Literal(part) for part in _base64_offsets(data))
            current = encoded
        if len(current) > _MAX_VALUES:
            raise RuleError("value expands to too many alternatives")
    return list(dict.fromkeys(current))


def _plain(value: object) -> str:
    """A value with Sigma's escapes undone and its wildcards kept as written."""
    text = str(value)
    out: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text) and text[index + 1] in "*?\\":
            out.append(text[index + 1])
            index += 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _windash(value: object) -> list[object]:
    if isinstance(value, _Literal):
        return [value]
    text = str(value)
    variants = [_SWITCH.sub(dash.replace("\\", "\\\\"), text) for dash in _WINDASH]
    return list(dict.fromkeys(variants))


def _base64_offsets(data: bytes) -> list[str]:
    """The three base64 forms of data at each byte offset, trimmed to the stable middle.

    Text embedded in a longer base64 string encodes differently depending on where it
    starts, so all three alignments are searched for.
    """
    start = (0, 2, 3)
    end = (None, -3, -2)
    out: list[str] = []
    for shift in range(3):
        encoded = base64.b64encode(b" " * shift + data).decode("ascii")
        part = encoded[start[shift] : end[(len(data) + shift) % 3]]
        if part:
            out.append(part)
    return out


def _sigma_pattern(value: str) -> tuple[str, str, bool]:
    """Split a Sigma value into its literal text and a LIKE pattern.

    * and ? are wildcards; a backslash before *, ? or another backslash escapes it. Any
    other backslash, as in a Windows path, is a plain character.
    """
    literal: list[str] = []
    pattern: list[str] = []
    wild = False
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value) and value[index + 1] in "*?\\":
            literal.append(value[index + 1])
            pattern.append(_escape_like(value[index + 1]))
            index += 2
            continue
        if char == "*":
            pattern.append("%")
            wild = True
        elif char == "?":
            pattern.append("_")
            wild = True
        else:
            pattern.append(_escape_like(char))
        literal.append(char)
        index += 1
    return "".join(literal), "".join(pattern), wild


def _escape_like(char: str) -> str:
    return "\\" + char if char in "\\%_" else char


def _predicate(column: str, match: str, value: object, modifiers: list[str]) -> tuple[str, list[Any]]:
    if value is None:
        if match != "equals":
            raise RuleError(f"null cannot be used with {match}")
        return f"({column} IS NULL OR CAST({column} AS VARCHAR) = '')", []
    if match == "re":
        if isinstance(value, _Literal):
            raise RuleError("re cannot follow an encoding modifier")
        return _regex_predicate(column, str(value), modifiers)
    if match == "cidr":
        # A malformed address does not match and does not fail the query, and the match
        # needs no DuckDB extension download.
        return network_predicate(column, _cidr_network(str(value))), []
    if match in {"gt", "gte", "lt", "lte"}:
        op = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[match]
        number = _number(value)
        if column in INT_COLUMNS:
            return f"{column} {op} ?", [number]
        return f"try_cast({column} AS DOUBLE) {op} ?", [number]
    if isinstance(value, _Literal):
        literal, pattern, wild = value.text, "".join(_escape_like(c) for c in value.text), False
    else:
        literal, pattern, wild = _sigma_pattern(str(value))
    if column in INT_COLUMNS and match == "equals" and not wild:
        return f"{column} = ?", [_number(literal)]
    text = f"coalesce(CAST({column} AS VARCHAR), '')" if column in INT_COLUMNS else f"coalesce({column}, '')"
    like = "LIKE" if "cased" in modifiers else "ILIKE"
    if match == "equals" and not wild:
        if "cased" in modifiers:
            return f"{text} = ?", [literal]
        return f"lower({text}) = lower(?)", [literal]
    if match == "contains":
        pattern = f"%{pattern}%"
    elif match == "startswith":
        pattern = f"{pattern}%"
    elif match == "endswith":
        pattern = f"%{pattern}"
    if pattern and set(pattern) == {"%"}:
        # A value of only wildcards ('*', or contains '*') asks for any value, so a field
        # the record does not have, or left empty, does not match it.
        return f"{text} <> ''", []
    return f"{text} {like} ? ESCAPE '\\'", [pattern]


def _regex_predicate(column: str, pattern: str, modifiers: list[str]) -> tuple[str, list[Any]]:
    if _RE2_UNSUPPORTED.search(pattern):
        raise RuleError("regex uses lookaround or a backreference, which is not supported")
    flags = "i"
    if "m" in modifiers:
        flags += "m"
    if "s" in modifiers:
        flags += "s"
    if not pattern.startswith("(?i)"):
        pattern = f"(?{flags})" + pattern
    elif flags != "i":
        pattern = f"(?{flags})" + pattern[4:]
    _compile_regex(pattern)
    text = f"CAST({column} AS VARCHAR)" if column in INT_COLUMNS else column
    return f"regexp_matches(coalesce({text}, ''), ?)", [pattern]


def _number(value: object) -> float:
    if isinstance(value, bool) or value is None:
        raise RuleError(f"not a number: {value!r}")
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except ValueError as exc:
        raise RuleError(f"not a number: {value!r}") from exc


def _cidr_network(cidr: str) -> str:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise RuleError(f"bad cidr {cidr}") from exc
    return str(network)


def _compile_regex(pattern: str) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise RuleError(f"bad regex: {exc}") from exc


def _parse_condition(condition: str, names: list[str]) -> object:
    tokens = _tokenize(condition)
    parser = _Parser(tokens, names)
    tree = parser.parse_or()
    if parser.peek() is not None:
        raise RuleError(f"trailing token {parser.peek()}")
    return tree


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    while index < len(condition):
        char = condition[index]
        if char.isspace():
            index += 1
            continue
        if char in "()":
            tokens.append(char)
            index += 1
            continue
        end = index + 1
        while end < len(condition) and not condition[end].isspace() and condition[end] not in "()":
            end += 1
        tokens.append(condition[index:end])
        index = end
    if not tokens:
        raise RuleError("empty condition")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]) -> None:
        self.tokens = tokens
        self.names = names
        self.index = 0

    def peek(self) -> str | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def pop(self) -> str:
        token = self.peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        self.index += 1
        return token

    def parse_or(self) -> object:
        node = self.parse_and()
        items = [node]
        while self.peek() and self.peek().lower() == "or":  # type: ignore[union-attr]
            self.pop()
            items.append(self.parse_and())
        return items[0] if len(items) == 1 else _Or(items)

    def parse_and(self) -> object:
        node = self.parse_factor()
        items = [node]
        while self.peek() and self.peek().lower() == "and":  # type: ignore[union-attr]
            self.pop()
            items.append(self.parse_factor())
        return items[0] if len(items) == 1 else _And(items)

    def parse_factor(self) -> object:
        token = self.pop()
        lowered = token.lower()
        if token == "(":
            inner = self.parse_or()
            if self.pop() != ")":
                raise RuleError("expected )")
            return inner
        if lowered == "not":
            return _Not(self.parse_factor())
        if lowered in {"1", "all"}:
            if self.pop().lower() != "of":
                raise RuleError("expected of")
            pattern = self.pop()
            matched = _expand(pattern, self.names)
            if not matched:
                raise RuleError(f"no selections match {pattern}")
            nodes: list[object] = [_Name(name) for name in matched]
            return _Or(nodes) if lowered == "1" else _And(nodes)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            raise RuleError(f"bad token {token}")
        if token not in self.names:
            raise RuleError(f"unknown selection {token}")
        return _Name(token)


def _expand(pattern: str, names: list[str]) -> list[str]:
    if pattern.lower() == "them":
        return list(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [name for name in names if name.startswith(prefix)]
    if pattern in names:
        return [pattern]
    return []


def _emit(node: object, fragments: dict[str, _Fragment]) -> _Fragment:
    if isinstance(node, _Name):
        item = fragments[node.name]
        return _Fragment(f"({item.sql})", list(item.params), item.outcomes)
    if isinstance(node, _Not):
        inner = _emit(node.item, fragments)
        return _Fragment(f"NOT ({inner.sql})", inner.params, frozenset(_kleene_not(v) for v in inner.outcomes))
    if isinstance(node, _And):
        return _all_of([_emit(item, fragments) for item in node.items])
    if isinstance(node, _Or):
        return _any_of([_emit(item, fragments) for item in node.items])
    raise RuleError("bad condition tree")


def _all_of(items: list[_Fragment]) -> _Fragment:
    return _combine(" AND ", items, _kleene_and)


def _any_of(items: list[_Fragment]) -> _Fragment:
    return _combine(" OR ", items, _kleene_or)


def _combine(op: str, items: list[_Fragment], rule: Any) -> _Fragment:
    if len(items) == 1:
        return items[0]
    params: list[Any] = []
    outcomes = items[0].outcomes
    for item in items:
        params.extend(item.params)
    for item in items[1:]:
        outcomes = frozenset(rule(a, b) for a in outcomes for b in item.outcomes)
    return _Fragment("(" + op.join(f"({item.sql})" for item in items) + ")", params, outcomes)


def _kleene_not(value: str) -> str:
    return {_T: _F, _F: _T}.get(value, _N)


def _kleene_and(left: str, right: str) -> str:
    if _F in (left, right):
        return _F
    if _N in (left, right):
        return _N
    return _T


def _kleene_or(left: str, right: str) -> str:
    if _T in (left, right):
        return _T
    if _N in (left, right):
        return _N
    return _F
