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
    "FileName": "file_path",
    "ImageLoaded": "file_path",
    "EventID": "event_code",
    "Computer": "host_name",
    "QueryName": "dns_question",
    "DestinationIp": "destination_ip",
    "DestinationPort": "destination_port",
    "IpAddress": "source_ip",
    "SourceIp": "source_ip",
    "SourcePort": "source_port",
    "IpPort": "source_port",
    "DestPort": "destination_port",
    "Message": "message",
    "eventName": "event_action",
    "eventSource": "cloud_service",
    "sourceIPAddress": "source_ip",
    "errorCode": "event_code",
    "userIdentity.arn": "user_id",
    "requestParameters.userName": "target_user_name",
    "responseElements.accessKey.userName": "target_user_name",
    "userAgent": "user_agent",
    "awsRegion": "cloud_region",
    "recipientAccountId": "cloud_account_id",
}

# CloudTrail fields that ingest keeps in the extra JSON under a shorter name. Sigma rules
# name them by their path in the CloudTrail record.
SIGMA_EXTRA_ALIASES: dict[str, str] = {
    "userIdentity.type": "identityType",
}

# Windows event fields that community rules check and that have no column of their own.
# Ingest keeps them, clipped, in the extra JSON of Windows event log records under these
# same names, and Sigma rules read them from there.
SIGMA_EXTRA_FIELDS: tuple[str, ...] = (
    "OriginalFileName",
    "Details",
    "Description",
    "ParentCommandLine",
    "ParentUser",
    "SourceIsIpv6",
    "DestinationIsIpv6",
    "TargetServerName",
    "TargetInfo",
    "Level",
    "Hashes",
    "Hash",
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
    # System, Application and Defender logs.
    "Provider_Name",
    "Channel",
    "Data",
    "ImagePath",
    "ServiceType",
    "StartType",
    "AccountName",
    "param1",
    "param2",
    "param3",
    "Binary",
    "HiveName",
    "DeviceName",
    "Origin",
    "Caption",
    "AppName",
    "ExceptionCode",
    "NewValue",
    "OldValue",
    "Value",
    "Path",
    "Feature_Name",
    "SourceName",
    "Reason",
    # RPC Firewall calls.
    "Function",
    "Protocol",
    "Endpoint",
    "InterfaceUuid",
    "OpNum",
    "ClientPrincipal",
    "AuthenticationLevel",
    "AuthenticationService",
    # Other Windows logs Sigma names (BITS, Task Scheduler, firewall, AppX, WMI and more).
    "RemoteName",
    "LocalName",
    "Configuration",
    "ModifyingApplication",
    "ModifyingUser",
    "ApplicationPath",
    "Action",
    "Address",
    "ProcessPath",
    "processPath",
    "PackageFullName",
    "PackagePath",
    "PackageSourceUri",
    "HasFullTrust",
    "ErrorCode",
    "UserName",
    "TaskName",
    "FileNameBuffer",
    "ProcessNameBuffer",
    "ModuleName",
    "AppID",
    "AppVersion",
    "CallingProcess",
    "ImageName",
    "Operation",
    "PossibleCause",
    "Query",
    "TargetUserSid",
    "SidList",
    "RequestedPolicy",
    "WorkstationName",
    "ComputerName",
    "PasswordLastSet",
    "TargetName",
    "ServerName",
    "ServerAddress",
    "RemoteAddress",
    "IsatapRouter",
    "ThreatName",
    # Security log details, and the remaining Sysmon and service fields that community
    # rules check. Listed last, so a crowded record drops these before the ones above.
    "TicketEncryptionType",
    "TicketOptions",
    "PreAuthType",
    "Status",
    "SubStatus",
    "PrivilegeList",
    "Service",
    "Keywords",
    "SubjectUserSid",
    "SubjectDomainName",
    "SubjectLogonId",
    "LogonId",
    "ProcessId",
    "ParentProcessId",
    "ClientProcessId",
    "ImpersonationLevel",
    "SamAccountName",
    "NewTargetUserName",
    "TargetOutboundUserName",
    "OldUacValue",
    "NewUacValue",
    "ObjectDN",
    "ObjectServer",
    "ObjectValueName",
    "Properties",
    "AdditionalInfo",
    "CertThumbprint",
    "ServiceStartType",
    "AuditPolicyChanges",
    "SubcategoryGuid",
    "AuditSourceName",
    "ClassName",
    "DeviceDescription",
    "Application",
    "SourceAddress",
    "DestAddress",
    "FilterOrigin",
    "LayerRTID",
    "FilterName",
    "ProviderContextName",
    "TaskContent",
    "TaskContentNew",
    "TemplateContent",
    "NewTemplateContent",
    "Contents",
    "StartAddress",
    "SourceUser",
    "SourceHostname",
    "FileVersion",
    "Type",
    "Device",
    "Destination",
    "Flags",
    "process",
    "payload",
    # Sysmon status and file time changes, and the smaller Windows logs below
    # (LDAP client, SMB server, AppX packaging).
    "State",
    "CreationUtcTime",
    "PreviousCreationUtcTime",
    "SearchFilter",
    "subjectName",
    "ClientAddress",
    "SigningUsed",
    "EncyptionUsed",
    "DistinguishedName",
)

# Windows event log channels, by the service name Sigma rules give them (logsource
# product windows, service ...). Ingest stores a record from one of these channels under
# that service, so community rules for it can run. Keys are lower case. A channel that is
# not listed keeps the generic service "event". The names follow the channels Windows
# writes; where SigmaHQ rules spell a channel two ways, both are listed.
WINDOWS_CHANNEL_SERVICES: dict[str, str] = {
    "security": "security",
    "system": "system",
    "application": "application",
    "microsoft-windows-sysmon/operational": "sysmon",
    "microsoft-windows-powershell/operational": "powershell",
    "windows powershell": "powershell",
    "microsoft-windows-windows defender/operational": "windefend",
    "microsoft-windows-taskscheduler/operational": "taskscheduler",
    "microsoft-windows-wmi-activity/operational": "wmi",
    "microsoft-windows-bits-client/operational": "bits-client",
    "microsoft-windows-windows firewall with advanced security/firewall": "firewall-as",
    "microsoft-windows-appxdeploymentserver/operational": "appxdeployment-server",
    "microsoft-windows-appxdeployment-server/operational": "appxdeployment-server",
    "microsoft-windows-codeintegrity/operational": "codeintegrity-operational",
    "microsoft-windows-dns-client/operational": "dns-client",
    "microsoft-windows-dns client events/operational": "dns-client",
    "microsoft-windows-ntlm/operational": "ntlm",
    "msexchange management": "msexchange-management",
    "microsoft-windows-applocker/exe and dll": "applocker",
    "microsoft-windows-applocker/msi and script": "applocker",
    "microsoft-windows-applocker/packaged app-deployment": "applocker",
    "microsoft-windows-applocker/packaged app-execution": "applocker",
    "dns server": "dns-server",
    "microsoft-windows-security-mitigations/kernel mode": "security-mitigations",
    "microsoft-windows-security-mitigations/user mode": "security-mitigations",
    "microsoft-windows-smbclient/security": "smbclient-security",
    "microsoft-windows-smbclient/connectivity": "smbclient-connectivity",
    "microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager",
    "openssh/operational": "openssh",
    "microsoft-windows-printservice/admin": "printservice-admin",
    "microsoft-windows-printservice/operational": "printservice-operational",
    "microsoft-windows-driverframeworks-usermode/operational": "driver-framework",
    "microsoft-windows-lsa/operational": "lsa-server",
    "microsoft-windows-shell-core/operational": "shell-core",
    "microsoft-windows-diagnosis-scripted/operational": "diagnosis-scripted",
    "microsoft-iis-configuration/operational": "iis-configuration",
    "microsoft-windows-kernel-file/analytic": "kernel-file",
    "microsoft-windows-dhcp-server/operational": "dhcp",
    "microsoft-windows-smbserver/connectivity": "smbserver-connectivity",
    "microsoft-windows-ldap-client/debug": "ldap",
    "microsoft-windows-bitlocker/bitlocker management": "bitlocker",
    "microsoft-windows-vhdmp/operational": "vhdmp",
    "microsoft-windows-appxpackaging/operational": "appxpackaging-om",
    "microsoft-windows-appmodel-runtime/admin": "appmodel-runtime",
    "microsoft-windows-capi2/operational": "capi2",
    "microsoft-windows-certificateservicesclient-lifecycle-system/operational": (
        "certificateservicesclient-lifecycle-system"
    ),
    "microsoft-windows-kernel-shimengine/operational": "kernel-shimengine",
    "microsoft-windows-kernel-shimengine/diagnostic": "kernel-shimengine",
    "microsoft-windows-application-experience/program-telemetry": "application-experience",
    "microsoft-windows-application-experience/program-compatibility-assistant": "application-experience",
    "microsoft-windows-ntfs/operational": "ntfs",
    "microsoft-windows-hyper-v-worker": "hyper-v-worker",
    "microsoft-windows-hyper-v-worker-admin": "hyper-v-worker",
    "microsoft-windows-kernel-eventtracing": "kernel-event-tracing",
    "microsoft-windows-kernel-eventtracing/admin": "kernel-event-tracing",
    "microsoft-windows-sense/operational": "sense",
    "microsoft-servicebus-client/admin": "servicebus-client",
    "microsoft-servicebus-client/operational": "servicebus-client",
    # Zero Networks' RPC Firewall writes its own log.
    "rpcfw": "rpcfw",
}
# The RPC Firewall writes an RPC call (event 3) as unnamed Data elements. These are their
# names, in order, as SigmaHQ's rpc_firewall rules and the firewall's documentation use them.
RPCFW_CALL_FIELDS: tuple[str, ...] = (
    "Function",
    "ProcessID",
    "ImagePath",
    "Protocol",
    "Endpoint",
    "ClientNetworkAddress",
    "InterfaceUuid",
    "OpNum",
    "ClientPrincipal",
    "AuthenticationLevel",
    "AuthenticationService",
    "SourcePort",
    "ServerNetworkAddress",
    "DestinationPort",
    "SubjectUserSid",
)


def positional_fields(provider: object, event_id: object, values: list[str]) -> dict[str, str]:
    """Names for a provider's unnamed Data values, by position, or nothing when unknown."""
    if not isinstance(provider, str) or provider.strip().lower() != "rpcfw" or str(event_id).strip() != "3":
        return {}
    return {name: value for name, value in zip(RPCFW_CALL_FIELDS, values, strict=False) if value}


def windows_service(channel: object) -> str | None:
    """The service a Windows channel is stored under, or None for a channel not listed.

    Sysmon and PowerShell logs are also recognized by name alone, since collectors
    sometimes shorten their channel names.
    """
    if not isinstance(channel, str):
        return None
    low = channel.strip().lower()
    if low.startswith("linux-"):
        # Sysmon for Linux names its log Linux-Sysmon/Operational; it is not a Windows log.
        return None
    service = WINDOWS_CHANNEL_SERVICES.get(low)
    if service is not None:
        return service
    if "sysmon" in low:
        return "sysmon"
    if "powershell" in low:
        return "powershell"
    return None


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
