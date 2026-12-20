# Event schema

The Huntwright event model uses Elastic Common Schema names in rules, hunt examples, and this document. DuckDB stores one column per field. The choice is recorded in [ADR 0002](adr/0002-schema-ecs.md).

All timestamps are UTC, stored as naive `TIMESTAMP` values.

## Fields

| Dotted name | Column | Meaning |
| --- | --- | --- |
| event.id | event_id | Stable id from provider, dataset, file, line, and content hash. When one line holds several records (an OTLP export request, an audit document, a JSON array) and two of them have the same content hash, each later one also has its count in the line added, so neither is lost |
| | content_hash | Activity identity at one-second resolution. The source line is not included. |
| @timestamp | event_time | Event time |
| | ingested_at | When Huntwright stored the row |
| event.kind | event_kind | `event` or `alert` |
| event.category | event_category | authentication, iam, network, process, file, web, cloud, configuration, session, email, metric, application, alert, other |
| event.type | event_type | info, start, access, change, or the ECS type when present |
| event.action | event_action | Operation, verb, or action |
| event.outcome | event_outcome | success, failure, unknown |
| event.dataset | event_dataset | Source table or Elastic dataset |
| event.provider | event_provider | sentinel, defender, entra, ual, azure_activity, windows (event XML, `.evtx`, flat JSON and Splunk text), elastic, auditd, syslog, aws, gcp, okta, google, kubernetes, github, atlassian, opencanary, applog |
| log.product | log_product | Sigma product |
| log.service | log_service | Sigma service |
| event.code | event_code | Event id or result code |
| message | message | Short redacted summary |
| user.name | user_name | Actor |
| user.id | user_id | Actor id |
| user.email | user_email | Actor mail address when the name looks like one |
| user.target.name | target_user_name | User the action changed |
| target.resource | target_resource | Role, resource, or object name |
| source.ip | source_ip | Client address |
| source.port | source_port | Client port |
| destination.ip | destination_ip | Destination address |
| destination.port | destination_port | Destination port |
| host.name | host_name | Computer or device |
| host.id | host_id | Host id when present |
| user_agent.original | user_agent | User agent, redacted |
| session.id | session_id | Correlation or session id, redacted if it is secret-shaped |
| session.token_hash | token_hash | 16 hex chars of SHA-256 of a redacted secret, when one was found |
| service.name | service_name | Application or workload |
| cloud.provider | cloud_provider | azure (Microsoft cloud records, not Windows or Linux host events), aws, gcp, or google; empty for other sources |
| cloud.account.id | cloud_account_id | Tenant or subscription id |
| cloud.region | cloud_region | Region |
| cloud.service.name | cloud_service | Cloud service |
| url.path | url_path | URL or path. Secret query values are redacted. |
| http.request.method | http_method | HTTP method |
| http.response.status_code | http_status | HTTP status |
| process.name | process_name | Process |
| process.command_line | process_command_line | Command line or PowerShell script block, up to 32,768 characters, with secret-shaped values and passwords given as arguments redacted; see [export.md](export.md). |
| process.parent.name | parent_process_name | Parent process |
| file.path | file_path | File or object path |
| dns.question.name | dns_question | DNS question |
| rule.name | rule_name | Vendor rule name for imported alerts |
| | mitre | Technique carried on a source alert, when present |
| event.severity | severity | critical, high, medium, low, info |
| | src_file | Source path |
| | src_line | Line or element number |
| | extra | Small JSON object of non-secret scalars (Okta's `targetDisplayNames` is a list of names). Directory audit records add `ModifiedProperties`, the names of changed properties; `ModifiedValues`, the new values of role, consent and MFA requirement properties only; `TargetResources`, each target's type, name, id and role; `TargetType`, the first target's type; `IsAdminConsent`; `ResultReason`; `AdditionalInfo` from `AdditionalDetails`; and, for an update to an enabled Conditional Access policy that removed protection, `PolicyWeakened` (what was removed, as counts and fixed control names, never the excluded ids) and `PolicyWeakenedKinds` (`state`, `grant`, `scope`, `exclusion`). |

## Inventory

Snapshots are stored beside events. They are not a timeline.

| Table | Key | Contents |
| --- | --- | --- |
| inventory_principals | object_id | User, group, service principal, or mailbox. `privileged` is true when a stored role assignment grants a privileged role. |
| inventory_roles | object_id | Role assignment or directory role, the role name, and up to 200 member ids. |
| inventory_applications | object_id | Application id and display name. |
| inventory_ca_policies | object_id | Microsoft Graph Conditional Access policy: name, state, included and excluded users, groups, roles, applications and named locations, client app types, the grant operator and controls (built-in controls, an authentication strength by name, terms of use), the names of session controls that are set, and when it was last changed. Lists are JSON arrays of up to 200 ids. |
| inventory_resources | object_id | Azure resource from Resource Graph (`az graph query` output, its `data` rows) or Resource Manager lists: the lowercased resource id, name, type, kind, location, resource group, subscription, tenant, SKU name, managed identity type and principal ids, and `managedBy`. Properties and tags are not kept. |

A record that matches none of those shapes is counted and not stored. Re-ingesting a snapshot file replaces the rows from that file. Names and ids are redacted before they are stored. Hunt queries can read every inventory table.

## Deduped rows

`events` keeps every ingested row. `events_deduped` is rebuilt for detection.

Rows are grouped by `content_hash` plus `session_id`, when there is one. From each group, every row in the one file that contains the most copies is kept. A tie keeps the file path that sorts first. Other files contribute no extra row for that group. Thirty identical requests in one export stay thirty rows, with or without a session id, so an agent that makes the same call twice in one second counts twice. A second export of those requests does not raise the count. The same session id from two files becomes one set of rows. A different id stays, even when the rest of the activity matches.

The content hash uses whole seconds and no per-record id, so one export that holds two copies of the same record keeps both.

## Log source catalog

Sigma `logsource.product` and `logsource.service` match `log_product` and `log_service`.

| Product | Service | Typical input |
| --- | --- | --- |
| entra | signinlogs | SigninLogs, AAD sign-in tables, Entra sign-in exports, Defender identity logons, Unified Audit Log `UserLoggedIn` and `UserLoginFailed` records from Entra ID |
| entra | riskdetection | Entra ID Protection risk detections: Graph riskDetections, Sentinel AADUserRiskEvents, UserRiskEvents diagnostic exports |
| entra | auditlogs | AuditLogs, directoryAudits, Unified Audit Log directory records (RecordType 8) |
| azure | graph | MicrosoftGraphActivityLogs, GraphAPIAuditEvents |
| azure | activitylogs | AzureActivity, Activity Log files |
| azure | diagnostics | AzureDiagnostics and unrecognized Sentinel tables |
| web | applicationgateway | AGWAccessLogs, AGWFirewallLogs |
| web | iis | W3CIISLog and IIS-shaped custom logs |
| web | application | Elastic documents with HTTP or URL fields and no more specific dataset |
| windows | security | SecurityEvent, Elastic `system.security`, and Security channel events saved as XML |
| windows | sysmon | Sysmon operational |
| windows | powershell | PowerShell transcripts and operational logs |
| windows | system, application, windefend | The System, Application and Windows Defender Operational channels, from XML, evtx, flat JSON, Splunk's text rendering, Elastic (`winlog.channel`) and Sentinel's Event table (`EventLog`) |
| windows | taskscheduler, wmi, bits-client, firewall-as and the other names in [detections](detections.md#your-own-and-community-rules) | The Windows channel Sigma gives that service name |
| windows | event | Any other Windows channel |
| windows | process | Defender DeviceProcessEvents |
| linux | auth | auth logs: Elastic's `system.auth` documents and syslog lines from sign-in, sudo, su, PAM and account programs |
| linux | auditd | auditd: `audit.log` records, `ausearch -i` output and Elastic's auditd documents |
| linux | sysmon | Sysmon for Linux |
| linux | syslog | Syslog: Elastic's `system.syslog` documents and syslog lines from every other program |
| application | java, python, ruby, nodejs, text | Application error logs as text, one event per entry (a line that starts with a time and a level, with the stack trace lines under it), from Logback, Log4j, Spring Boot, Tomcat, ZooKeeper, Spark, Hadoop, Python logging, Django, Flask, Gunicorn, Ruby Logger, Rails and winston, and JSON entries from pino, bunyan, winston, Logback's logstash encoder, Log4j 2's JsonLayout, python-json-logger and structlog (with the error's type, message and stack trace in `message`). A text entry's time without an offset is read in the zone given to `ingest --text-time-zone`; a JSON entry's is taken as UTC; the service is the language read from the log's stack frames, or `text` when it could not be told; `event_action` is the first exception named, or the level; `extra` keeps `level` and the process id when the log gives one (Ruby's text format, and a JSON entry's numeric `pid` or `process`, as pino, bunyan and python-json-logger write it); text before a log's first entry is reported, not stored |
| atlassian | audit | Atlassian Data Center audit log events (Bitbucket, Jira, Confluence), from the audit log file or REST API (`event_action` is the audit action; `extra` keeps `category`, `action`, `area`, `level`, `method`, `authorType` and `affectedObjects` as type:name pairs; changed values and extra attributes are not kept) |
| opencanary | events | OpenCanary honeypot events, raw or from Elastic (`event_code` is the log type and `event_action` its name; `extra` keeps the attempted `username` and `honeycred`; passwords and other `logdata` values are not kept) |
| windows | rpcfw | RPC Firewall's event log; its call events (3) are stored as `rpc call` with the client, server and principal, and `extra` keeps `InterfaceUuid`, `OpNum`, `Function`, `Protocol`, `Endpoint`, `ClientPrincipal` and the authentication level and service, named by the firewall's documented order when the event leaves them unnamed |
| github | audit | GitHub enterprise and organization audit log events, from streaming, the REST API or Elastic (`event_action` is the audit action, `cloud_service` its category on streamed and REST API events; `extra` keeps `org`, `business`, `repo`, `user`, `team`, `operation_type` and `visibility` when they are plain names; tokens, secret names and setting values are not kept) |
| k8s | audit | Kubernetes API server audit events, raw or from Elastic (`extra` keeps `k8sResource`, `k8sSubresource`, `k8sNamespace`, `k8sApiGroup`, the authorization `decision`, and from a request's pod spec, `hostPaths` and `capabilities` as lists; nothing else from request or response bodies) |
| claude_code | events | Claude Code's OpenTelemetry events in OTLP JSON (`event_action` is the event name without `claude_code.`, such as `tool_result`, `tool_decision`, `api_request`; `target_resource` is the tool, `server/tool` for an MCP tool, the model, or for `mcp_server_connection` the MCP server's name, with outcome `success` for `connected` and `failure` for `failed`; a shell tool's command is `process_command_line` with category `process` and a file tool's file is `file_path` with category `file`; a decision's outcome is `success` for accept and `failure` for reject; `extra` keeps the tool name, decision and who made it, classifier verdict and category, permission mode, MCP server scope, an MCP connection's status and transport, error type, model, token counts, cost, duration, skill and subagent names, `sandbox_disabled`, and a fetched address's `url_host` and `url_query_length`; prompts, tool output, error text and other tool arguments are not kept) |
| opentelemetry | mcp, gen_ai | OpenTelemetry MCP client and server spans (`event_action` is `mcp.method.name`) and GenAI spans (`event_action` is `gen_ai.operation.name`) in OTLP JSON. `target_resource` is the tool, prompt, resource address without its query, agent or model; `session_id` is the MCP session or GenAI conversation id; an MCP server span's `client.address` is `source_ip`, a client span's `server.address` is `destination_ip`; a `file://` resource is `file_path`; from opt-in tool arguments only a command, a file path and an address's host and query length are kept. `extra` keeps the span kind, trace id, duration, provider, models, token counts, tool type and call id, agent name, error type and MCP protocol version. Messages, system instructions, tool results and prompt variables are not kept. Other spans are not read |
| opentelemetry | gen_ai, or the service name | OpenTelemetry log records in OTLP JSON that are not Claude Code's: GenAI events keep their name, model and conversation id and never their body; other records keep the body as `message` and the severity |
| bedrock | invocations | Amazon Bedrock model invocation logs (`event_action` is the operation, `target_resource` the model id, `user_name` the caller as CloudTrail names it; `extra` keeps the request id, identity ARN, token counts and error code; the input and output bodies and the caller's request metadata are not kept) |
| falco | events | Falco |
| m365 | officeactivity | OfficeActivity |
| m365 | unifiedaudit | Unified Audit Log records from other workloads (`extra` keeps `Workload`, `ResultStatus`, `ApplicationId` and `ObjectId` when they are GUIDs, `RequestType` from `ExtendedProperties`, `Directionality` and `DeliveryAction` on threat intelligence mail, `AlertName` on Security and Compliance alerts, and `Payload` on Security and Compliance Center cmdlets: the cmdlet, its parameter names and the values of option parameters only) |
| m365 | email | Defender email tables |
| network | dns | DNS tables |
| network | flow | VNet flow analytics |
| azure | metrics | AzureMetrics, Usage |
| azure | heartbeat | Heartbeat |
| aws | cloudtrail | CloudTrail records, EventBridge CloudTrail events and Sentinel's AWSCloudTrail table |
| okta | okta | Okta System Log events and Sentinel's OktaSystemLogs and Okta_CL tables |
| google_workspace | login, admin, token, saml, drive, and other application names | Google Workspace Reports API activities and Sentinel's GoogleWorkspaceReports and GWorkspace_ReportsAPI_*_CL tables |
| gcp | audit | Google Cloud audit log entries (`protoPayload` of type `AuditLog`) |

An Entra sign-in has the same `event_action` and `event_code` whichever export it came from. The action is the operation name with the client in brackets, such as `Sign-in activity (Browser)`; Microsoft Graph's sign-in export has no operation name and is given `Sign-in activity`. The code is the result code as text (`0` for success, `50126` for a wrong password), from `ResultType` or, in a Graph export, from `status.errorCode`.

Azure Monitor diagnostic exports (one JSON object per record with `time`, `category`, and `properties`) are classified by `category`, so a file of sign-ins is read as SigninLogs whatever it is called. Fields in `properties` win over the envelope, except that `TimeGenerated` is taken from the envelope `time`: Entra writes one record per MFA attempt with the same request id and creation time, and only the envelope time tells them apart. The envelope `identity` is a display name and is not used as the account.

In Unified Audit Log sign-in records, `ResultStatus` describes the audit write, so the outcome comes from the operation name, the result code from `ErrorNumber`, and the user agent from `ExtendedProperties`.

In Unified Audit Log directory records, `target_resource` comes from the role, app role, application, and service principal names in `ModifiedProperties` (and the domain name for domain operations). When an application update adds privileged application permissions to `RequiredResourceAccess`, in Unified Audit Log or Entra audit records, `target_resource` is `Requested application permissions added:` followed by the permission names. Only permission ids are read, and only those in a fixed list of privileged Graph and Exchange application permissions are named. Other property values are not copied, because they can hold credential material. In Exchange records (`Workload`, or `OfficeWorkload` in Sentinel's OfficeActivity table, is `Exchange`), `target_resource` lists the cmdlet parameters that were given a value, without the values, and `target_user_name` is the mailbox owner when the record names one. When `MoveToFolder` names RSS Feeds, RSS Subscriptions, Conversation History, Deleted Items or Junk Email, `target_resource` starts with `MoveToFolder:` and that folder name. Other folder names are not kept. For a parameter that sends mail elsewhere (`ForwardTo`, `ForwardAsAttachmentTo`, `RedirectTo`, `ForwardingSmtpAddress`, `ForwardingAddress`, `BlindCopyTo`, `CopyTo`, `RedirectMessageTo` and `AddToRecipients`), the domain of each address in its value is listed first, as `ForwardTo:example.org`, up to 5 in all; the addresses themselves are not kept.

Windows event XML names its log in `Channel`. An event with no `Channel` (XML that was trimmed, converted or written by hand) is given the usual log of its provider when that is Sysmon, Security auditing, PowerShell, the Service Control Manager, Windows Defender, the Task Scheduler or WMI activity, and is stored as `windows` / `event` otherwise. In Sysmon events the actor is `User`, or `SourceUser` on events 8 and 10.

Splunk's text rendering of Windows events maps its header lines to the XML names (`EventCode` to `EventID`, `ComputerName` to `Computer`, `LogName` to `Channel`) and its message labels to the event's field names. `Account Name` and `Account Domain` become `Subject*` or `Target*` by the section they are in. An indented line with no label continues the field above it. The rendering carries no offset: times are read in the zone given to `ingest --text-time-zone` (UTC by default) and stored in UTC. A date that does not exist is counted as malformed (`winevent_text_time`).

Splunk search exports (`splunk search -output json`, the REST export endpoint, or the results endpoint's `results` list) are unwrapped: each row's `_raw` is read as its own format (a JSON record, Windows event XML, Splunk's text rendering, audit records, which are joined across rows by event as in an audit log, or a syslog line with a program tag). For the text rendering and syslog lines, Splunk's `_time` replaces the time read from the text when it has an offset, since Splunk applied the forwarder's zone and year when it indexed the event. Rows with no `_raw` are a table of search fields and are skipped; `_raw` text in any other form is counted as malformed (`splunk_raw_unrecognized`).

Linux audit logs are read one record per line: raw `audit.log` (with or without a `node=` prefix), the ENRICHED format, whose upper-case fields after a group separator name users and syscalls, and `ausearch -i` output, whose separator and `time->` lines are skipped. A file is read this way when its first record is an audit line. Raw times are epoch seconds and are stored as UTC; `ausearch -i` prints local times, which are read in the zone given to `ingest --text-time-zone`. Values auditd hex-encodes (EXECVE arguments, `proctitle`, `name`, `cwd`, `comm`, `exe`, `cmd`, `key`) are decoded, with NUL and other control characters turned into spaces; a SYSCALL record's `a0` to `a3` are numbers and stay as written. A user-space record's fields inside `msg='...'` are read as the record's own. The record is stored as log product `linux`, service `auditd`, provider `auditd`, `event_code` and `event_action` the record type (upper and lower case). `event_category` follows the type: process (EXECVE, PROCTITLE, SYSCALL, USER_CMD and the like), file (PATH, CWD), network (SOCKADDR), authentication (USER_AUTH, USER_LOGIN, CRED_ACQ and the like), iam (ADD_USER, USER_MGMT, GRP_MGMT and the like), configuration (CONFIG_CHANGE, DAEMON_*, SERVICE_START and SERVICE_STOP, BPF), or other. `user_name` is the login user (`AUID`, kept across sudo and su) or, when it is unset, the record's account or user name. When the record gives only numbers, as raw `audit.log` does, `user_id` is the login user's number (`auid`), or, when that is unset and no account is named, the number the program ran as (`uid`), and `user_name` is that number written as `uid 1000`, so alerts can still group and name events by user. A record that names an account keeps no `uid`, which belongs to the program that logged it. `process_name` is `exe`, or an EXECVE record's first argument. `process_command_line` is an EXECVE record's arguments joined with spaces, a PROCTITLE record's decoded title, or a USER_CMD record's `cmd` (the command run through sudo). `file_path` is a PATH record's `name`, `source_ip` is `addr` and `session_id` is `ses` (unset values, such as 4294967295, are dropped). `host_name` is the `node` name only, since a user-space record's `hostname` names the remote client. The records of one audit event (same time and serial) are read together: a record with no user, session, program or result of its own (EXECVE, CWD, PATH, PROCTITLE and the like) takes `user_name`, `user_id`, `session_id`, `process_name` (`exe`) and `event_outcome` (`success`) from the event's SYSCALL record. `extra` keeps only the record's own fields. A record is held until 32 other events have started or the file ends, so records of one event that are further apart than that are not joined. `extra` keeps the record's fields under their own names, as the auditd Sigma rules check them, with `serial`, the number of the audit event, so records of one event can be found together. A password given as its own argument after a flag (`-p`, `--password`), or after a user name (`curl -u user:PASSWORD`), is masked in the stored argument too. A line that is not an audit record is counted as malformed (`auditd`).

Elastic's audit documents (dataset `auditd.log` from Filebeat or Elastic Agent, and `auditd_manager.auditd` or other documents with `auditd.message_type` from Auditbeat) are stored the same way, one event per audit record, with provider `elastic` and the document's dataset, so one Auditbeat document can be several events. The original lines are read when the document kept them (`auditd.messages`, or `event.original` made of audit lines), and the login user's name from `auditd.user.audit.name` or `user.audit.name` fills `AUID` where the lines give only the number. Otherwise the records are rebuilt from the fields: `auditd.log.*` or `auditd.data.*` under their own names, `record_type` or `message_type` (upper case) as `type`, a syscall given by name also as `SYSCALL`, and fields the collectors moved to ECS put back: `exe` from `process.executable`, `comm` from `process.name`, `pid`, `ppid`, `auid` and `AUID` from `user.audit`, `ses` from `auditd.session`, `exit` from `process.exit_code`, `addr` from `source.address`, `terminal` from `user.terminal`, and the result from `auditd.result` or `event.outcome` (`success` on a SYSCALL record, `res` on others). `uid`, `UID`, `gid`, `euid` and `egid` come from `user.*` only for a SYSCALL record, since both collectors put the login user in `user.id` for user-space records. An EXECVE record gets its arguments from `process.args`, a PROCTITLE record its title from `process.title`, a CWD record `cwd` from `process.working_directory` and a PATH record `name` from `file.path`. An Auditbeat document also gives an EXECVE record when it has `process.args`, and a PATH record for each of the first 64 entries of `auditd.paths`. `host_name` is the document's `host.name`. A document whose time cannot be read is stored as an ordinary Elastic event.

Linux syslog text files are read one message per line: the classic form (`Dec 14 09:02:00 host program[pid]: message`, with an optional `<priority>` in front), the ISO form that rsyslog and `journalctl -o short-iso` write (`2026-12-14T09:02:00-0600 host program[pid]: message`), and RFC 5424's `<priority>1` prefix. A file is read this way when its first message has a program tag and most of its first lines read as syslog; `journalctl` lines that start with `-- ` are skipped. Besides `.log` files, files named as syslog daemons name them are read: `auth.log`, `secure`, `syslog`, `messages`, `kern.log`, `daemon.log`, `user.log`, `cron`, `maillog` and `mail.log`, each with an optional rotation number or date and `.gz`. Such a file that holds something else is reported as unrecognized. A classic time is read in the zone given to `ingest --text-time-zone` and takes its year from when the file was last written (the latest year that does not put it more than a day later); an ISO time keeps its offset. Each message is stored with log product `linux`, provider `syslog`, `host_name` the host, `process_name` the program (a path's last part), and service and dataset `auth` for sign-in, sudo, su, PAM and account programs (`sshd`, `sudo`, `su`, `login`, `passwd`, `useradd`, `systemd-logind` and the like, or any program written with a PAM module beside it, as `sshd(pam_unix)`) or `syslog` for the rest. `message` is the whole message, and `extra` keeps `program` and `pid`. A line with a time and host but no program tag is kept with no program. These messages are read into fields:

| Message | Stored as |
| --- | --- |
| sshd `Accepted` or `Failed <method> for [invalid user] USER from ADDR port N` | authentication `ssh_login`, `success` or `failure`, `user_name`, `source_ip`, `source_port` |
| sshd `Invalid user USER from ADDR` | authentication `ssh_invalid_user`, outcome `unknown` (sshd writes a `Failed` line for the same try) |
| PAM `authentication failure; ... rhost= user=` | authentication `pam_auth_failure`, `failure` for programs that log only through PAM; `unknown` for sshd, which also writes a `Failed` line |
| PAM `session opened` or `closed for user U [by B]` | session `session_opened` or `session_closed`; with `by`, `user_name` is who ran su or sudo and `target_user_name` the session's user |
| sudo `USER : [reason ;] TTY= ; PWD= ; USER= ; COMMAND=` | process `sudo_command`, `user_name`, `target_user_name`, `process_command_line`, `failure` when sudo gave a reason such as wrong passwords |
| su (`(to root) USER on TTY`, `FAILED SU`, `Successful su for X by Y`) | authentication `su`, `user_name`, `target_user_name` |
| useradd, groupadd, userdel, usermod, gpasswd, passwd, chpasswd | iam `user_created` (with `UID` and `GID` in `extra`), `group_created`, `user_deleted`, `group_member_added` (`target_resource` the group), `password_changed` |
| systemd-logind `New session N of user U.` | session `session_started`, `session_id` |
| cron `(USER) CMD (COMMAND)` | process `cron_command`, `user_name`, `process_command_line` |

Other messages keep `event_action` as the program. A password in a sudo or cron command line, or in the message, is masked like any other command line. A line that rsyslog folded (`message repeated 3 times: [ ... ]`) is read as its inner message and stored once, with `repeated` in `extra`, so a folded run of failures counts as one. A line that does not start with a syslog time and host is counted as malformed (`syslog`).

Records of Sentinel's Syslog table (any record with `SyslogMessage` beside `ProcessName`, `Facility`, `SeverityLevel`, `HostName` or `Computer`, in a file of any name) are read the same way, with provider `sentinel`: `ProcessName` and `ProcessID` are the program and process id, `Computer` (or `HostName`) the host, `TimeGenerated` the time, and `Facility` and `SeverityLevel` are kept in `extra` as `facility` and `severity`. When `ProcessName` is empty and the message starts with a `program[pid]:` tag, the tag is read from the message. A record from the `sysmon` program whose message is Sysmon event XML is read as a Sysmon for Linux event instead, and a record with no readable time is read as any other Sentinel record.

Windows events written flat, with their event fields at the top level beside `EventID` and `Channel` (or `SourceName`), are read as Windows events, not as Elastic documents, even with an `@timestamp`, as long as they have no `event` or `winlog` object. The host is `Computer` or `Hostname`; a top-level `host` names the collector and is used only when neither is present. Sysmon's `UtcTime` is preferred over `@timestamp`, which records when the collector received the event. For Sysmon events, `event_category` follows the event id (process, network, file, configuration), `user_name` is `User` without its domain (a bare SID is dropped, and the collector's `AccountName`, which names the Sysmon service, is never used), process access (8 and 10) puts the source program in `process_name` and the target program in `target_resource`, process access (10) sets `event_action` to `process access` and the access mask in lower case (`process access 0x1410`), and registry events (12 to 14) put the key in `target_resource`.

Windows events saved as XML are read one `<Event>` at a time. A record with a DTD or entity declaration is refused, an event without `EventID` is counted as malformed, and an event larger than 8 MB is skipped.

Windows event log files (`.evtx`) are read with the optional `evtx` package and each record goes through the same XML reader. A file that is not an event log is reported as `evtx`, a damaged record as `evtx_record` (reading continues with the next record), and a file with 10,000 damaged records in a row as `evtx_too_many_errors` (reading stops). When the package is not installed, each `.evtx` file is reported once as `evtx_reader_missing`.

AWS CloudTrail records are recognized by `eventSource`, `eventName`, and `eventTime`. The actor is `root` for the root account, the invoking service for AWS services, the IAM user name, or `Role/Session` for an assumed role, with the ARN in `user_id`. `requestParameters.userName` is the target user (for `CreateAccessKey` without one, the user named in the response, who is the caller), and the first of a fixed list of resource parameters (role, policy, group, bucket, trail, key, and similar names) is the target resource. A record with `errorCode`, or a console sign-in whose result is `Failure`, is a failure. An access key id is never stored as text: its fingerprint goes in `token_hash`, and only a temporary `ASIA` key is also the session id. `extra` keeps the names of request parameters and, of their values, only those that cannot hold a secret: in `requestValues`, GuardDuty's `enable`, the four public access block flags, the bucket versioning state, an instance attribute's name and Lambda layer ARNs; in `responseValues`, the console sign-in result, `publiclyAccessible`, an export task's state, and `****` in place of any pending RDS master password. Container commands in a task definition are kept in `containerCommands`, with passwords and other secrets redacted as in host command lines, and the session issuer's type in `sessionIssuerType`. Policy documents, user data, environment variables and other request and response values are not stored. A policy document in a policy write is read to set `extra.grantsAllActions` (an Allow statement whose action and resource are both `*`) and then dropped; a document longer than 131,072 characters or one that does not parse sets nothing.

Okta System Log events are recognized by `eventType`, `published`, `actor`, and `outcome`. The actor's `alternateId` is the user, except when it is an address (ThreatInsight), which leaves the user empty. A `User` target becomes the target user and other targets the target resource. `externalSessionId` is the session id. `extra` keeps the outcome reason, place, network, proxy flag, and authentication step. `targetDisplayNames` lists the name of every target. Of the debug data it keeps `behaviors`, `threatSuspected`, `logOnlySecurityData` and the path of `requestUri`; the request's query string and the debug hashes are not kept, and path segments that look like tokens or ids (16 or more URL-safe characters with a digit, as in password reset and activation links) are stored as `{token}`. `security.threat.*` events are stored as vendor alerts.

Google Workspace Reports API activities are recognized by `kind` or by an `id` with `applicationName` and `time`. Each activity becomes one row named by its first event. The actor's mail address is the user and `customerId` the account. Only listed parameters are kept (login type, challenge method and status, suspicious flag, visibility, document type), plus target names from user, group, and document parameters, the name of a changed setting (`SETTING_NAME`), and its new value (`NEW_VALUE`) only when that is `true` or `false`; other values, such as a new setting value that could be a key, certificate or address, are dropped.

IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are stored as the IPv4 address in `source_ip` and `destination_ip`.

`event.category` is set from the same classification, or from ECS `event.category` when the document already has one.

Google Cloud audit entries keep the full `methodName` as `event.action` and the API host as `cloud_service`. The caller's mail address is the user, `requestMetadata.callerIp` the source address, `resourceName` the target, and the project id the account. A service account key name is stored only as `token_hash`. A non-zero `status.code` is a failure. `extra` keeps the log kind (`activity`, `data_access`, `system_event` or `policy`), the roles an IAM policy change added (`addedRoles`), and `privilegedRoleAdded` when one of them is owner, editor, or a role that manages IAM, service account keys or tokens, secrets, or compute, storage, GKE or Cloud Functions as an admin, the permissions IAM checked for the call (`permissions`, up to 20) with `permissionsGranted` (`true` only when every check was granted), and the resource type. Member names in the policy change are not copied. Workspace audit entries shared to Cloud Logging (from `admin.googleapis.com` and `login.googleapis.com`) also keep the first Workspace event's name (`eventName`), its `SETTING_NAME` and its `NEW_VALUE` when that is `true` or `false`.

Azure OpenAI and AI Services request logs (`RequestResponse`) name no caller when an account key is used. The AI account in the resource id stands in for the identity, written as `resource:` and the lower-cased account id, so the account's usual networks can be learnt.

## Alerts and chains

`alerts` stores one row per analytic group: id, title, severity, time span, description, comma-separated tactics and techniques, a JSON entity list, an evidence count, and a JSON list of up to 8 ids of the events a rule matched. Volume and sequence analytics store an empty list.

`alert_triage` stores one status per alert (`alert_id`, `status`, `updated_at`), and `alert_notes` the notes on an alert (`note_id`, `alert_id`, `created_at`, `text`, at most 2,000 characters and 200 notes an alert, redacted before storage). Detect does not clear them. Alert ids are a hash of the analytic, the entity and the start time, so a status follows the same alert across detect runs; rows whose alert a later run did not raise stay and are counted as stale. An alert with no `alert_triage` row is `new`.

`chains` stores the correlated timeline as JSON. Scores prefer critical alerts and technique coverage. A chain title is "Web foothold to cloud privilege escalation" when analytic `HW-FOOTHOLD-001` is a member.
