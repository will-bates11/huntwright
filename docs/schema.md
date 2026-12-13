# Event schema

The Tracewright event model uses Elastic Common Schema names in rules, hunt examples, and this document. DuckDB stores one column per field. The choice is recorded in [ADR 0002](adr/0002-schema-ecs.md).

All timestamps are UTC, stored as naive `TIMESTAMP` values.

## Fields

| Dotted name | Column | Meaning |
| --- | --- | --- |
| event.id | event_id | Stable id from provider, dataset, file, line, and content hash |
| | content_hash | Activity identity at one-second resolution. The source line is not included. |
| @timestamp | event_time | Event time |
| | ingested_at | When Tracewright stored the row |
| event.kind | event_kind | `event` or `alert` |
| event.category | event_category | authentication, iam, network, process, file, web, cloud, configuration, session, email, metric, alert, other |
| event.type | event_type | info, start, access, change, or the ECS type when present |
| event.action | event_action | Operation, verb, or action |
| event.outcome | event_outcome | success, failure, unknown |
| event.dataset | event_dataset | Source table or Elastic dataset |
| event.provider | event_provider | sentinel, defender, entra, ual, azure_activity, elastic |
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
| cloud.provider | cloud_provider | Usually azure |
| cloud.account.id | cloud_account_id | Tenant or subscription id |
| cloud.region | cloud_region | Region |
| cloud.service.name | cloud_service | Cloud service |
| url.path | url_path | URL or path. Secret query values are redacted. |
| http.request.method | http_method | HTTP method |
| http.response.status_code | http_status | HTTP status |
| process.name | process_name | Process |
| process.command_line | process_command_line | Command line, redacted |
| process.parent.name | parent_process_name | Parent process |
| file.path | file_path | File or object path |
| dns.question.name | dns_question | DNS question |
| rule.name | rule_name | Vendor rule name for imported alerts |
| | mitre | Technique carried on a source alert, when present |
| event.severity | severity | critical, high, medium, low, info |
| | src_file | Source path |
| | src_line | Line or element number |
| | extra | Small JSON object of non-secret scalars. Directory audit records add `ModifiedProperties`, the names of changed properties without their values. |

## Inventory

Snapshots are stored beside events. They are not a timeline.

| Table | Key | Contents |
| --- | --- | --- |
| inventory_principals | object_id | User, group, service principal, or mailbox. `privileged` is true when a stored role assignment grants a privileged role. |
| inventory_roles | object_id | Role assignment or directory role, the role name, and up to 200 member ids. |
| inventory_applications | object_id | Application id and display name. |

A record that matches none of those shapes is counted and not stored. Re-ingesting a snapshot file replaces the rows from that file.

## Deduped rows

`events` keeps every ingested row. `events_deduped` is rebuilt for detection.

When `session_id` is present, the dedupe key is `content_hash` plus that id. The same id from two files becomes one row. A different id stays, even when the rest of the activity matches.

When `session_id` is absent, every row from the one file that contains the most copies of that content hash is kept. A tie keeps the file path that sorts first. Other files contribute no extra row for that hash. Thirty identical requests in one export stay thirty rows. A second export of those requests does not raise the count.

## Log source catalog

Sigma `logsource.product` and `logsource.service` match `log_product` and `log_service`.

| Product | Service | Typical input |
| --- | --- | --- |
| entra | signinlogs | SigninLogs, AAD sign-in tables, Entra sign-in exports, Defender identity logons |
| entra | auditlogs | AuditLogs, directoryAudits |
| azure | graph | MicrosoftGraphActivityLogs, GraphAPIAuditEvents |
| azure | activitylogs | AzureActivity, Activity Log files |
| azure | diagnostics | AzureDiagnostics and unrecognized Sentinel tables |
| web | applicationgateway | AGWAccessLogs, AGWFirewallLogs |
| web | iis | W3CIISLog and IIS-shaped custom logs |
| web | application | Elastic documents with HTTP or URL fields and no more specific dataset |
| windows | security | SecurityEvent and Elastic `system.security` |
| windows | sysmon | Sysmon operational |
| windows | powershell | PowerShell transcripts and operational logs |
| windows | process | Defender DeviceProcessEvents |
| linux | auth | auth logs |
| linux | auditd | auditd |
| linux | syslog | Syslog |
| k8s | audit | Kubernetes audit |
| falco | events | Falco |
| m365 | officeactivity | OfficeActivity |
| m365 | unifiedaudit | Unified Audit Log |
| m365 | email | Defender email tables |
| network | dns | DNS tables |
| network | flow | VNet flow analytics |
| azure | metrics | AzureMetrics, Usage |
| azure | heartbeat | Heartbeat |

`event.category` is set from the same classification, or from ECS `event.category` when the document already has one.

## Alerts and chains

`alerts` stores one row per analytic group: id, title, severity, time span, description, comma-separated tactics and techniques, a JSON entity list, an evidence count, and up to one sample event id from Sigma.

`chains` stores the correlated timeline as JSON. Scores prefer critical alerts and technique coverage. A chain title is "Web foothold to cloud privilege escalation" when analytic `TW-FOOTHOLD-001` is a member.
