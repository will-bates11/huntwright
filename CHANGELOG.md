# Changelog

Notable changes to Huntwright, newest first. Versions follow [Semantic Versioning](https://semver.org/). Before 1.0.0, a minor version may change the case file layout, rule ids or command options.

## Unreleased

- The AIR-DS-2026-001 evaluation notes were removed from the documentation.
- The alert table in the UI can be searched by text, filtered by severity as well as status, and sorted by time or severity, across the whole case. `/api/alerts` takes `q`, `severity` and `sort`.
- The events behind an alert are shown as labelled fields. The entities a chain's alerts share are listed by kind in place of the drawing, which implied links the data does not hold.
- A viewer sees each status as text. Alert rows report whether they are open to screen readers, every control shows keyboard focus, severity labels have more contrast, and the page works at phone width.
- Status change and note times end in `Z`, as event times do. This changes `created_at`, `changed_at` and `updated_at` in the API and in `triage` output.
- A guide to pulling CloudTrail from S3 and Azure diagnostic exports from a storage account with the cloud's own tools, `docs/cloud-storage.md`, with each recipe run against a local stand-in.

## 0.1.4 (2026-12-21)

- `serve --operators FILE` gives each operator of a shared UI their own access token and a role, analyst or viewer (read only). `huntwright operator` makes a token and the entry for the file. Removing an entry ends that person's access without a restart. See ADR 0007.
- Every status change and note records its time and who made it, shown in the UI, `huntwright triage` and the JSON report (`status_by`, `status_at`). `huntwright triage --author NAME` records a name from the command line.
- Wrong access tokens are counted for each source address, so one sender can no longer lock every operator out.
- `scripts/agent_lab.py` runs on Windows: each run gets its own profile folders, and the lab no longer sets `OTEL_METRICS_EXPORTER=none`, which made Claude Code 2.1.81 send no telemetry. All 13 scenarios pass there with Claude Code 2.1.353; the result is in `docs/evaluation/agent-lab.md`.

## 0.1.3 (2026-12-20)

- HW-LEGACY-001: a medium alert when a legacy sign-in client at one address tries two or more Entra accounts and each is stopped only after the password was accepted, by an MFA requirement or Conditional Access.
- HW-PS-002: a low alert, one for each host, for PowerShell started with an encoded command that HW-PS-001 found nothing bad in or that could not be decoded.
- A new rule, `hw-lsass-remote-thread`, for a thread started inside LSASS by another program (Sysmon event 8).
- A `mailboxes.json` file is loaded into the inventory as mailbox principals, as the docs always said. It used to be skipped. Mailboxes from Exchange are keyed by their own `Guid`.

## 0.1.2 (2026-12-20)

- Security: a hunt query could read any file the Huntwright process could read, from the command line or the web UI's hunt box, for example with `SELECT * FROM 'file.csv'`. Case databases are now opened with DuckDB's external access off, so no query can reach a file outside the case. Versions 0.1.0 and 0.1.1 are affected.
- A log file that stops being readable part-way, such as a gzip cut off by an interrupted download, keeps the records read before the break and reports one error for the rest. The whole file used to be counted as failed.
- A folder named twice on one `ingest` command is read once, so its skipped files are not listed twice.
- The gate and CI measure test coverage and fail below 90%.
- The docs said a `mailboxes.json` file loads into the inventory tables. It does not: it is kept out of the events and listed as skipped.
- A hunt query that fails in DuckDB (a mistyped column, say) is reported as an error. It used to end the command with a traceback, and in the UI the request got no answer. A query may end in a `--` comment.
- The web UI's case choice belongs to the browser tab. Opening another case no longer changes the case for everyone using the server, and a status or note goes to the case its sender was looking at. API requests name their case in the `X-Huntwright-Case` header; one without it gets the case the server was started with. `POST /api/case` now only checks that a case can be opened.
- Windows event XML with no `Channel` element is stored as a Windows event, named by its provider, instead of as an Azure diagnostics record that no Windows rule ran on.
- Sysmon events 8 and 10 take their account from `SourceUser`.
- Entra sign-ins from a Microsoft Graph export get the `event_action` that Sentinel's SigninLogs gives them (`Sign-in activity (Browser)`, where it was `Browser`) and their result code in `event_code`, where it was empty. MFA interrupts in a Graph export therefore no longer count as failed sign-ins in the spray analytics. Cases ingested before this keep the old values until they are ingested again.
- New analytic HW-GUESS-001: failed sign-ins from one address that end in a successful one, for many accounts (high) or for one account (medium). Its threshold can be set in the tuning file.

## 0.1.1 (2026-12-20)

- Published on PyPI: `pip install huntwright`.
- The README's links and pictures use full addresses, so they work on the PyPI project page.
- Package metadata gains keywords, classifiers and project links.
- PyYAML 6.0.5.

## 0.1.0 (2026-12-20)

First public release.

### Ingest

- Streaming readers for Microsoft Sentinel and Log Analytics tables, Defender XDR, Entra ID, the Microsoft 365 Unified Audit Log, Azure Activity Log, Elastic NDJSON, Windows events (XML, `.evtx` with the optional `evtx` package, Splunk's text rendering and flat NXLog or Windows Event Forwarding records), Splunk search exports, Linux auditd and syslog, Sysmon for Linux, AWS CloudTrail, Okta, Google Workspace, Google Cloud, Kubernetes, GitHub and Atlassian audit logs, OpenCanary, application error logs, OpenTelemetry agent and MCP telemetry in OTLP JSON, and Amazon Bedrock invocation logs.
- One ECS-aligned event model in a DuckDB file per case, with a deduplicated view for exports that overlap.
- Entra ID and Azure directory snapshots stored as inventory, separate from events.
- Secret-shaped values are redacted before they are stored and again on export.
- Parallel normalization for large inputs.

### Detect

- A Sigma-compatible rule runner with 84 original rules, support for community rule field names and log sources through `detect --rules`, and Sigma correlation rules (specification 2.1).
- Native analytics for sprays, request cadence, Kerberoasting, MFA fatigue, token reuse, lateral movement, cloud privilege changes, Conditional Access policy weakening, and agent-driven activity, including checks on coding agent and MCP telemetry.
- A tuning file for suppressions, severities, thresholds, correlation settings, account aliases and Sigma placeholders.
- Alerts that share a user, host, address, session or token are joined into chains mapped to MITRE ATT&CK.

### Investigate and report

- Commands: `ingest`, `detect`, `hunt`, `report`, `serve`, `eval`, `cases`, `triage` and `demo`.
- A web UI with the chain timeline, entity graph, alert table, triage status and notes, and a read-only hunt box. It binds to loopback by default; a remote bind needs an access token and can use TLS.
- Reports in JSON and Markdown, an ATT&CK Navigator layer, and alert exports as ECS 8.17 and OCSF 1.5 documents.
- An evaluation scorer for a label file.

### Platforms

- Python 3.12 or newer on Linux and Windows. The test gate is run on both.

### Known limitations

- See [Limitations](README.md#limitations) in the README.
