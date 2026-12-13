"""ECS-aligned column layout for the Tracewright event model.

Dotted names are the public field names used by Sigma rules, hunt examples, and the schema
document. DuckDB stores one flat column per field so filters can use indexes.
"""

from __future__ import annotations

# (column, sql type). event_id is the primary key. content_hash clusters duplicate exports.
COLUMNS: list[tuple[str, str]] = [
    ("event_id", "VARCHAR"),
    ("content_hash", "VARCHAR"),
    ("event_time", "TIMESTAMP"),
    ("ingested_at", "TIMESTAMP"),
    ("event_kind", "VARCHAR"),
    ("event_category", "VARCHAR"),
    ("event_type", "VARCHAR"),
    ("event_action", "VARCHAR"),
    ("event_outcome", "VARCHAR"),
    ("event_dataset", "VARCHAR"),
    ("event_provider", "VARCHAR"),
    ("log_product", "VARCHAR"),
    ("log_service", "VARCHAR"),
    ("event_code", "VARCHAR"),
    ("message", "VARCHAR"),
    ("user_name", "VARCHAR"),
    ("user_id", "VARCHAR"),
    ("user_email", "VARCHAR"),
    ("target_user_name", "VARCHAR"),
    ("target_resource", "VARCHAR"),
    ("source_ip", "VARCHAR"),
    ("source_port", "INTEGER"),
    ("destination_ip", "VARCHAR"),
    ("destination_port", "INTEGER"),
    ("host_name", "VARCHAR"),
    ("host_id", "VARCHAR"),
    ("user_agent", "VARCHAR"),
    ("session_id", "VARCHAR"),
    ("token_hash", "VARCHAR"),
    ("service_name", "VARCHAR"),
    ("cloud_provider", "VARCHAR"),
    ("cloud_account_id", "VARCHAR"),
    ("cloud_region", "VARCHAR"),
    ("cloud_service", "VARCHAR"),
    ("url_path", "VARCHAR"),
    ("http_method", "VARCHAR"),
    ("http_status", "INTEGER"),
    ("process_name", "VARCHAR"),
    ("process_command_line", "VARCHAR"),
    ("parent_process_name", "VARCHAR"),
    ("file_path", "VARCHAR"),
    ("dns_question", "VARCHAR"),
    ("rule_name", "VARCHAR"),
    ("mitre", "VARCHAR"),
    ("severity", "VARCHAR"),
    ("src_file", "VARCHAR"),
    ("src_line", "BIGINT"),
    ("extra", "VARCHAR"),
]

COLUMN_NAMES: list[str] = [name for name, _typ in COLUMNS]

INT_COLUMNS = {"source_port", "destination_port", "http_status"}

# Public dotted name -> column. Rules and docs use the dotted names.
FIELD_MAP: dict[str, str] = {
    "@timestamp": "event_time",
    "event.id": "event_id",
    "event.kind": "event_kind",
    "event.category": "event_category",
    "event.type": "event_type",
    "event.action": "event_action",
    "event.outcome": "event_outcome",
    "event.dataset": "event_dataset",
    "event.provider": "event_provider",
    "event.code": "event_code",
    "message": "message",
    "user.name": "user_name",
    "user.id": "user_id",
    "user.email": "user_email",
    "user.target.name": "target_user_name",
    "target.resource": "target_resource",
    "source.ip": "source_ip",
    "source.port": "source_port",
    "destination.ip": "destination_ip",
    "destination.port": "destination_port",
    "host.name": "host_name",
    "host.id": "host_id",
    "user_agent.original": "user_agent",
    "session.id": "session_id",
    "session.token_hash": "token_hash",
    "service.name": "service_name",
    "cloud.provider": "cloud_provider",
    "cloud.account.id": "cloud_account_id",
    "cloud.region": "cloud_region",
    "cloud.service.name": "cloud_service",
    "url.path": "url_path",
    "http.request.method": "http_method",
    "http.response.status_code": "http_status",
    "process.name": "process_name",
    "process.command_line": "process_command_line",
    "process.parent.name": "parent_process_name",
    "file.path": "file_path",
    "dns.question.name": "dns_question",
    "rule.name": "rule_name",
    "log.product": "log_product",
    "log.service": "log_service",
    "event.severity": "severity",
}

# Field names used by community Sigma rules (SigmaHQ) for Sysmon, Windows Security,
# PowerShell and CloudTrail, mapped to the column ingest fills from that same field. Only
# fields ingest actually keeps are listed. A field Tracewright does not keep (Hashes,
# OriginalFileName, GrantedAccess, Details and so on) is left out on purpose: the rule
# engine treats it as unknown, so a check on it can never be what makes a rule fire.
SIGMA_FIELD_MAP: dict[str, str] = {
    "CommandLine": "process_command_line",
    "ScriptBlockText": "process_command_line",
    "Payload": "process_command_line",
    "Image": "process_name",
    "NewProcessName": "process_name",
    "SourceImage": "process_name",
    "ParentImage": "parent_process_name",
    "ParentProcessName": "parent_process_name",
    "TargetImage": "target_resource",
    "TargetObject": "target_resource",
    "TargetFilename": "file_path",
    "ImageLoaded": "file_path",
    "EventID": "event_code",
    "Computer": "host_name",
    "QueryName": "dns_question",
    "DestinationIp": "destination_ip",
    "DestinationPort": "destination_port",
    "IpAddress": "source_ip",
    "eventName": "event_action",
    "eventSource": "cloud_service",
    "sourceIPAddress": "source_ip",
    "errorCode": "event_code",
    "userIdentity.arn": "user_id",
    "userAgent": "user_agent",
    "awsRegion": "cloud_region",
    "recipientAccountId": "cloud_account_id",
}

# Windows event fields that community rules check and that have no column of their own.
# Ingest keeps them, clipped, in the extra JSON of Windows event log records under these
# same names, and Sigma rules read them from there.
SIGMA_EXTRA_FIELDS: tuple[str, ...] = (
    "OriginalFileName",
    "Details",
    "Description",
    "ParentCommandLine",
    "Hashes",
    "Product",
    "Company",
    "Initiated",
    "IntegrityLevel",
    "ObjectName",
    "DestinationHostname",
    "ServiceFileName",
    "User",
    "ObjectType",
    "RelativeTargetName",
    "PipeName",
    "CallTrace",
    "GrantedAccess",
    "SubjectUserName",
    "ContextInfo",
    "ProcessName",
    "ShareName",
    "Signed",
    "LogonType",
    "TargetUserName",
    "AccessMask",
    "AccessList",
    "AttributeLDAPDisplayName",
    "SignatureStatus",
    "CurrentDirectory",
    "AttributeValue",
    "ServiceName",
    "AuthenticationPackageName",
    "EventType",
    "LogonProcessName",
    "ObjectClass",
    "Signature",
    "StartModule",
    "StartFunction",
)

KEYWORD_COLUMNS = (
    "message",
    "process_command_line",
    "url_path",
    "event_action",
    "target_resource",
    "file_path",
)


def create_events_sql() -> str:
    parts: list[str] = []
    for name, typ in COLUMNS:
        if name == "event_id":
            parts.append(f"{name} {typ} PRIMARY KEY")
        elif name == "content_hash":
            parts.append(f"{name} {typ} NOT NULL")
        else:
            parts.append(f"{name} {typ}")
    body = ",\n  ".join(parts)
    return f"CREATE TABLE IF NOT EXISTS events (\n  {body}\n)"
