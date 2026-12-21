# Architecture

Huntwright is a local pipeline. A case is a directory with one DuckDB file. Ingest can normalize records in worker processes when the input is large (see [What is implemented](capabilities.md#parallel-ingest)); the other steps run in one process.

```
exports -> reader -> normalizer -> events table
                                      |
                                      v
                              events_deduped
                                      |
                    sigma SQL + native SQL
                                      |
                                      v
                                 alerts
                                      |
                                      v
                              entity chains
                                      |
                    CLI report / loopback UI / eval
```

## Ingest

Readers stream JSONL, NDJSON, gzip, JSON arrays, `{records: [...]}` / `{value: [...]}` wrappers, several such documents one after another in one file (CloudTrail log files joined into one, for example; in JSONL a line whose only field is a `Records` or `records` list is read as that list), TSV, Windows events as XML or `.evtx` (with the optional `evtx` package), and text logs: Splunk's rendering of Windows event logs, Linux audit logs, syslog files and application error logs. A `.log` file is read only when its first lines match one of these formats, and anything else is reported as unrecognized. Exchange message-trace objects (`Received`, `SenderAddress`, `RecipientAddress`, `FromIP`) and Unified Audit Log TSV columns (`CreationDate`, `UserId`, `Operation`, `ClientIP`) become events. A TSV row that is missing most of its header columns counts as malformed and does not stop the file. A file that stores nothing is listed on the ingest report with a reason. Each record is normalized independently. Failures increment a counter and store the path, line, and error class. The original line is not stored.

Paths under memory-dump, disk-image, triage, or packet-capture directory names are refused before a file is opened.

## Normalize

Records are classified from file name and fields into a provider (`sentinel`, `defender`, `entra`, `ual`, `azure_activity`, `windows`, `elastic`, `auditd`, `syslog`, `aws`, `gcp`, `okta`, `google`, `kubernetes`, `github`, `atlassian`, `opencanary`, `applog`) and a Sigma log source (`log_product`, `log_service`). Each source with its own record shape (CloudTrail, Okta, Google Workspace and Cloud, Kubernetes, GitHub, Atlassian, OpenCanary, JSON application logs) is recognized by its fields before the Elastic and Microsoft readers, so a file of any name is read correctly. Vendor-specific objects such as Entra `initiatedBy`, Activity Log `operationName`, Kubernetes `objectRef`, and nested ECS documents are flattened into the common columns. The full catalog is in [schema.md](schema.md#log-source-catalog).

## Store

`events` is the system of record. Inserts go through the DuckDB appender into a fixed staging table, then a merge that names only schema columns. `events_deduped` collapses a second export of the same activity. Rows are grouped by the content hash plus the session or correlation id, when there is one. From each group, every row in the file that holds the most copies is kept, including repeated requests that share a one-second timestamp, and the other files add nothing. The hash includes the command line, message, process, and file fields, so different endpoint events in the same second stay separate. The source line is not part of the hash. Volume analytics read `events`. See [ADR 0001](adr/0001-storage-duckdb.md) and [ADR 0002](adr/0002-schema-ecs.md).

Operator triage (`alert_triage`, `alert_notes`, and `alert_triage_log`, which keeps every status change with its author) lives in the case file beside the alerts but in its own tables, because detect clears and rewrites `alerts` on every run. Reports and the UI join the status in by alert id. A server started with `serve` can show any case in the same case folder, and keeps no current case: every API request names its case in the `X-Huntwright-Case` header, and a request without the header gets the case the server was started with. The page keeps its case for the browser tab, so two operators, or two tabs, can work different cases on one server, and a status or note goes to the case its sender was looking at. The case the server was started with stays open. Any other case is opened on first use and closed after five minutes without a request, when more than eight are open (least recently used first), and when the server stops, because an open case is locked against other programs such as a `detect` run.

The UI and the default report list a page of chains and alerts. `huntwright report --full` writes every chain and alert. Entity graph labels are stacked on separate rows so a chain with many entities does not draw them on top of each other.

Directory snapshots (folders named `entra-state` or `azure-state`, optionally with a label between such as `entra-contoso-state`, and files named `mailboxes.json`) load into `inventory_principals`, `inventory_roles`, `inventory_applications`, `inventory_ca_policies` and `inventory_resources`. They are not inserted into `events`. Strings are redacted before those rows are stored. A role-assignment alert notes when one of its principals was already privileged in the snapshot, and the entity panel shows that flag. After detect, `detect/inventory_context.py` reads the events each alert's rule matched and, where they name a Conditional Access policy (by id, or by name on an event about a policy) or an Azure resource (by resource id, or the nearest resource above a child id such as a role assignment), adds the snapshot's facts and date to the alert's description, at most two of each kind.

## Detect

Sigma rules compile to parameterized SQL. The engine is the in-house subset, and the shipped rules are original. Community rule field names and log sources are mapped onto the normalized columns for each supported source, and correlation rules run over the matches of the rules they name. SigmaHQ packs are not part of the tree. Native analytics are SQL plus a small amount of Python for sequence checks. Alerts carry MITRE tactic and technique tags. See [docs/detections.md](detections.md) and [ADR 0003](adr/0003-sigma-engine.md). Secret values are removed before insert ([ADR 0005](adr/0005-security-model.md)).

## Correlate

Alerts that share a user, host, address, session, or token fingerprint, and whose times fall within eight hours, are unioned into a chain. A chain is not allowed to span more than twelve hours, and a single alert is not listed as a chain. Entity values that appear on more than 40 alerts are not used as links. The chain timeline is the member alerts in time order, with tactics in first-seen order.

## Interfaces

The CLI opens the case, runs one command, and exits. `serve` binds a small HTTP server. Static files are a fixed map. Every POST endpoint (hunt, triage status, notes, opening a case and sign-out) requires the header `X-Huntwright-Client: local`, those that take data accept only a JSON object, and the server reads the request body before it decides, so a keep-alive connection cannot desynchronize. See [ADR 0005](adr/0005-security-model.md).

## Evaluate

`huntwright eval` writes an unlabelled summary, or scores a `huntwright.eval.v1` label file. Scoring is technique overlap with a time slack, optional entity overlap, and a tactic-order score against the best chain.
