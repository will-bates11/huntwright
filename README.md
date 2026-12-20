# Tracewright

Tracewright is a local tool for detecting and investigating intrusions in Windows endpoint logs (Security, Sysmon, PowerShell, System, Application, Defender and other event logs), Linux logs (auditd, syslog and Sysmon for Linux), Azure, Entra ID, and Microsoft 365, with support for AWS CloudTrail, Google Cloud, Okta, Google Workspace, Kubernetes, GitHub and Atlassian audit logs, OpenCanary honeypots, application error logs, and AI agent and model telemetry (Claude Code and OpenTelemetry agent and MCP records, and Amazon Bedrock model invocation logs). It is aimed at defenders who already have log exports, including activity that looks like an automated or agent-driven operator: machine-speed request cadence, scripted tool chains, rapid credential reuse, and a path from a web foothold to a cloud role assignment.

It is not tied to one tenant or one sample dataset. Point it at your own exports.

## Implemented

- Streaming ingest of Microsoft Sentinel / Log Analytics `.jsonl` and `.jsonl.gz` tables, Defender XDR advanced hunting tables, Entra ID sign-in and directory audit exports, Microsoft 365 Unified Audit Log JSONL and TSV (including records from the Office 365 Management Activity API), Azure Monitor diagnostic exports of Entra sign-in, audit, and Graph activity logs, Exchange message-trace JSON, Azure Activity Log JSON, and Elastic NDJSON (Windows Security, Sysmon, PowerShell, Linux auth, auditd, syslog, IIS, Kubernetes audit, Falco, and other ECS documents in the same files), Windows events saved as XML (`.xml`, `.xml.gz`) and Sysmon for Linux events in the same form (also from Sentinel's Syslog table and Elastic's `sysmon_linux` dataset), Windows event log files (`.evtx`, with the optional `evtx` package), Splunk's text rendering of Windows event logs (`.log`, `.log.gz`), Splunk search exports (one `result` object per line from `splunk search -output json` or the REST export endpoint, or the results endpoint's `results` list), read as the event in each row's `_raw` (JSON, Windows XML or text rendering, audit records or syslog lines) with Splunk's `_time` used where the text has no year or zone, Linux audit logs (`audit.log` lines, the ENRICHED format included, and `ausearch -i` output), Linux syslog text files (`auth.log`, `secure`, `syslog`, `messages` and the other files syslog daemons write, with their rotations such as `auth.log.1` and `syslog.2.gz`, in the classic, ISO time and `journalctl` forms, and the same messages from Sentinel's Syslog table), AWS CloudTrail records (CloudTrail log files with a `Records` list, such files joined into one file, one record per line, EventBridge events, and Sentinel's `AWSCloudTrail` table), Okta System Log events (API or one per line, and Sentinel's `OktaSystemLogs` and older `Okta_CL` tables), Google Workspace Reports API activities (with an `items` list or one per line, and Sentinel's `GoogleWorkspaceReports` and older `GWorkspace_ReportsAPI_*_CL` tables), Google Cloud audit log entries (Cloud Logging exports with an `entries` list, or one per line), including Vertex AI and Gemini API data access logs, Kubernetes API server audit events (one per line), GitHub enterprise and organization audit log events (from audit log streaming or the REST API), Atlassian Data Center audit logs (Bitbucket, Jira and Confluence `*.audit.log` files and the audit REST API), OpenCanary honeypot logs, OpenTelemetry logs and spans in OTLP JSON (Claude Code's events, GenAI spans from agent frameworks, and MCP client and server spans, one export request per line or one per file, as the OpenTelemetry Collector's file exporter writes them), Amazon Bedrock model invocation logs (one record per line or per file, metadata only), and application error logs (Java, Spring Boot, Tomcat, Python, Django, Rails and Node.js loggers, as text that starts each entry with a time and a level, stack traces included, or as JSON from pino, bunyan, winston, Logback, Log4j 2, python-json-logger and structlog). Windows events written flat, with their event fields beside `EventID` and `Channel`, as NXLog, Windows Event Forwarding exports and the OTRF Security-Datasets write them, are read as Windows events even when a Logstash hop added `@timestamp`. Their time is a `TimeGenerated` field or Sysmon's `UtcTime` where there is one, otherwise the `@timestamp`, which is when the record reached the collector, otherwise NXLog's `EventTime`, read as UTC when it has no offset. A `.log` file is read only when its content is one of these formats; other `.log` files are reported as unrecognized. Tomcat's `catalina.out` is read once renamed to end in `.log`.
- Malformed records are counted and reported. A bad line does not stop the run. Record buffers are capped.
- Memory dumps, disk images, triage collections, and packet captures are refused by path so those trees are not parsed by mistake.
- Normalization into one ECS-aligned event model stored in a DuckDB file per case. See [docs/schema.md](docs/schema.md).
- Directory snapshots in folders named `entra-state` or `azure-state` (optionally with a label between, such as `entra-contoso-state`) and `mailboxes.json` files load into inventory tables (principals, roles, applications, Conditional Access policies from Microsoft Graph, and Azure resources from Resource Graph or `az resource list`). They are not events, and hunt queries can read them. A role-assignment alert notes when the target was already privileged in that snapshot. An alert whose matched events name a Conditional Access policy or an Azure resource in the snapshot says what the snapshot shows: the policy's state, grant controls and exclusions, or the resource's type, resource group and whether its managed identity is privileged.
- A Sigma-compatible rule runner, plus original rules shipped in `src/tracewright/rules/sigma/`. `detect --rules DIR` runs your own or community Sigma rules beside the shipped ones: rules written for Sysmon, Windows Security, PowerShell, System, Application, Defender, Kernel-File file access (or Security 4663 on files), about 40 other Windows event logs, Sysmon for Linux (process, network and file rules), Linux auditd, CloudTrail, Entra ID sign-in and audit logs and ID Protection risk detections, Azure activity logs, the Microsoft 365 Unified Audit Log, Google Cloud and Google Workspace audit logs, Kubernetes, GitHub and Bitbucket audit logs, OpenCanary, RPC Firewall, application error logs, and Okta use their own field names and log source categories, and each rule that cannot run is listed with the reason. `scripts/bench_sigma_regression.py --sigma DIR` checks the runner against the recorded events in a local SigmaHQ checkout. SigmaHQ rules are not included. See [docs/detections.md](docs/detections.md#sigma-rules) and [ADR 0003](docs/adr/0003-sigma-engine.md).
- Sigma correlation rules (specification 2.1): `event_count`, `value_count`, `value_sum`, `value_avg`, `value_percentile`, `temporal` and `temporal_ordered`, with `group-by`, `aliases`, `generate` and chains of correlations. Windows slide over each match rather than falling into fixed buckets. The older aggregation form in a detection, `selection | count(Field) by Group > N` with `count`, `sum`, `avg`, `min` or `max`, runs as the matching correlation. Four shipped correlation rules flag a burst of discovery commands on one host, one account logging on to many hosts, one IAM user refused many different AWS actions, and an address whose refused web attacks are followed by one the server accepted. See [docs/detections.md](docs/detections.md#correlation-rules).
- Native analytics for machine-speed cadence, web and account sprays (including slow sprays from addresses that never succeed and sprays split across many addresses), MFA push fatigue, Kerberoasting, Graph directory enumeration, federated credentials added to applications, an account made owner of an application by someone else, a user's on-premises anchor changed outside directory sync, an enabled Conditional Access policy switched off, set to report-only, stripped of a grant control, narrowed or given new exclusions, one application reading many mailboxes, single RC4 service tickets for user-run services, applications used from a new address after a credential change, PowerShell that downloads or runs code (encoded or written out), device code sign-ins, attack tool user agents, one user cycling through many operating systems from one address, one user's sign-ins alternating between two networks within minutes, many service principals created in a burst, credential bursts, token reuse across addresses, scripted stage chains, suspicious Microsoft Graph changes, web activity followed by a cloud privilege change, AWS root sign-in without MFA, an access key created for another IAM user, an IAM policy that allows every action on every resource, repeated denied role assumptions, accounts locked out from one address, an Okta session used from more than one address, sessions worked in agent turns, identities worked for 12 hours without a break, sensitive changes from a network the identity never used, AI models on AWS Bedrock, Azure OpenAI and Google Vertex AI invoked after checking or unlocking model access, coding agents or MCP servers started by web servers, run with approvals off by scripts, or given settings in a web root, agent sessions that read credentials and then send data to another machine, and agent sessions that keep running into their own deny rules or safety classifier. AWS, Google Cloud, Okta and Google Workspace share one list of attack stages and one key per person, so a stage chain can cross them. Volume analytics split each entity into sessions on idle gaps. See [docs/detections.md](docs/detections.md).
- Alerts that one identity triggers on 3 or more days fold into one low `Recurring` alert, except occurrences from a public address that identity used on no other day. One alert whose activity runs without a break across 3 or more days, like an application polling a vault all week, folds the same way.
- Correlation of alerts that share a user, host, address, session, or token into a timeline mapped to MITRE ATT&CK tactics and techniques. A user is matched across sources: `CONTOSO\alex` in Windows logs and `alex@contoso.com` in Entra ID join one chain when `contoso.com` is one of the organization's mail domains (domains that at least 5 accounts sign in to Entra ID with, plus any listed in the tuning file). Machine accounts, built-in accounts, and other domains are never joined by name. Accounts whose names differ are joined through `identities` in the tuning file.
- A tuning file (`detect --tuning`) for one environment: allow known activity by analytic and user, address range, or host, with a reason and an optional expiry date; change an analytic's severity; change the count thresholds of the volume analytics and the timespan and threshold of Sigma correlation rules; list account aliases; and give the values of the `%name%` placeholders that Sigma rules with the `expand` modifier use. See [Tuning](#tuning).
- CLI: `ingest`, `detect`, `hunt`, `report`, `serve`, `eval`, `cases`, `triage`, and `demo`, which builds a sample case from invented logs.
- A loopback web UI with the chain timeline, an entity list and graph, the alert table (click a row for the events behind the alert and its notes), and a read-only hunt box.
- Alert triage: each alert has a status (new, investigating, escalated, false positive, benign, or resolved) and notes, set in the UI's alert table or with `tracewright triage`. The alert table can show only open alerts (new, investigating or escalated) or one status, and the JSON report gives each alert's status. Secrets in a note are redacted before it is stored. Alert ids come from the analytic, the entity and the start time, so a status and its notes stay with the alert when detect runs again. `tracewright cases` lists the cases in the case folder with their open alert counts, and the UI can switch between them.
- Remote access to the UI with `serve --allow-remote`: the operator signs in with an access token (made and printed at start, or read from `--token-file`) and gets an HttpOnly, SameSite=Strict session cookie for 12 hours. `--tls-cert` and `--tls-key` serve it over TLS 1.2 or later.
- JSON and Markdown reports, and an ATT&CK Navigator layer (`report --format navigator`) of the techniques the case's alerts map to, scored by highest severity. The layer holds technique ids, analytic ids, counts, and severities only. Every alert can also be exported one per line as an Elastic Common Schema 8.17 document (`report --format ecs`) or an OCSF 1.5 Detection Finding (`report --format ocsf`), for loading into a SIEM. Reports and exports show up to 5 redacted lines from the events behind each alert: the events a rule matched, or for volume and sequence analytics the alert's window narrowed to its entities. See [docs/export.md](docs/export.md). Secret-shaped values are redacted before storage and again on export. The case file does not keep a reversible copy. Redaction markers show the type and original character span, not the value. See [ADR 0005](docs/adr/0005-security-model.md).
- An evaluation scorer for a documented label file. It runs without labels and scores when labels are supplied.

## Planned

- A published adapter for the AIR-DS-2026-001 v1.2.0 label layout once that file schema exists.

## Limitations

- Thresholds are heuristics. They miss a slow operator and they fire on legitimate automation such as a build pipeline or a health check. A small spray, such as 9 Kerberos pre-authentication failures from one address, stays below the defaults; `thresholds` in the tuning file can lower them for an environment. Known gaps include a spray whose victims happen to sign in within 10 minutes of the guess, AES Kerberoasting of fewer than 5 services (10 in a case shorter than 3 days) or of the same services every day, MFA fatigue of 3 prompts sent from an address the user already uses, Graph enumeration below 50 reads or by an identity that already reads the directory, and encoded PowerShell obfuscated in ways other than ticks, joined strings, the format operator with literal pieces, strings read back to front, filler removed with a plain `-replace` or `.Replace()`, character codes, and compressed base64 (XOR decoding is counted as obfuscation but not undone, and a `-replace` with a regular expression is not undone). An administrator who requests AES tickets for 5 new service accounts looks the same as roasting.
- Splunk's text rendering of Windows event logs, `ausearch -i` output, classic syslog lines and application text logs whose times have no offset carry no time zone. Their times are taken as UTC unless `ingest --text-time-zone` names the forwarder's (or the audited host's) zone (an IANA name such as `America/Chicago`). One zone applies to every text log in that ingest run. In the hour repeated when daylight time ends, the earlier of the two times is used. Classic syslog lines (`Dec 14 09:02:00`) carry no year either: each takes the latest year that does not put it more than a day after the file was last written, so a copied file whose modification time was reset, or a file that spans more than a year, gets wrong years. ISO and `journalctl -o short-iso` lines keep their own year and offset. JSON application log entries without an offset are always taken as UTC.
- TW-KERB-002 leaves out services that 5 or more accounts asked RC4 tickets for in the case, so roasting a service that many legacy clients use is not reported. A case with only one ticket cannot tell a legacy client from a roasting tool, and is reported at medium.
- From Office 365 audit records of Exchange cmdlets, Tracewright keeps the names of the parameters that were set, not their values. A forwarding alert names the mailbox, the cmdlet and the domains mail is sent to (up to 5), but not the addresses. Forwarding to an internal recipient written as an Exchange legacy name shows no domain. The other value read is an inbox rule's target folder, and only when it is one attackers use to hide mail (RSS Feeds, RSS Subscriptions, Conversation History, Deleted Items, Junk Email). A hiding rule that files mail in any other folder and neither deletes it nor marks it read is reported only as a low plain inbox rule, or not at all when the rule only moves one sender's mail into a folder.
- Splunk search exports are read only from rows that keep `_raw`. A table of fields made by `stats` or `table` holds no event and is not read. Other text in `_raw`, such as web server access lines or application log entries, is reported as unrecognized.
- The MFA method rule fires on every successful registration, including new staff setting up MFA and people replacing a phone. TW-SESSION-001 needs the user to switch networks and back within 10 minutes; a token replayed from the attacker's network while the user is idle is not reported, and a split-tunnel VPN that sends sign-ins out two networks fires until the user has used both networks on 2 earlier days of the case. TW-SPN-002 also fires on deployment pipelines that create many service principals at once (medium when an application does it). The permission request rule names only the application permissions listed in the normalizer (Graph roles that write roles, apps, policies, users, domains, or authentication methods, or read or send all mail or files, and Exchange `full_access_as_app`); other permissions are not reported.
- TW-MAIL-001 also fires on backup, archiving and eDiscovery applications that read every mailbox. TW-OWNER-001 fires when an administrator adds a colleague as an application owner on purpose.
- TW-DEVICECODE-001 also fires on legitimate device code sign-ins from command line tools and shared-device apps. TW-TOOL-001 only knows tools that announce themselves; a renamed user agent is not reported.
- Folding repeated alerts can lower the severity of an intrusion that recurs daily from the same addresses. The folded alert keeps the span and evidence count.
- Ingesting both a Sentinel export and an Elastic export of the same activity stores both copies. Analytics read `events_deduped`: a session or correlation id collapses across files, and without one the file with the most copies of that activity is kept in full so repeated requests inside one export stay distinct. The spray analytics also drop a Unified Audit Log copy of an Entra sign-in when SigninLogs holds the same account, address and outcome logged from 5 minutes before to 15 minutes after it, so a sign-in loaded from both logs counts once. Other analytics that read sign-ins still see both copies.
- Shipped rules and analytics are written mostly for Windows, Entra ID, Microsoft 365, Azure, AWS, Okta, Google Cloud, Google Workspace and web server logs, plus one Falco rule. Linux, GitHub, Atlassian Data Center, OpenCanary, Kubernetes and application logs have a smaller set of shipped rules each (see [docs/detections.md](docs/detections.md#sigma-rules)), and RPC Firewall has none. On these sources, other alerts come from the analytics that read sign-ins and requests from any source (request cadence and password sprays) and from community or your own Sigma rules run with `detect --rules`.
- The Sigma runner matches normalized columns. Community rule field names are mapped to them only for Windows event logs, Sysmon for Linux, CloudTrail, Entra ID, Azure activity logs, the Microsoft 365 Unified Audit Log, Google Cloud, Google Workspace, Kubernetes, GitHub and Bitbucket audit logs, OpenCanary, RPC Firewall, application error logs and Okta, and only where ingest keeps the field; auditd rules read the fields of each audit record as auditd writes them. A check on any other field never makes a rule fire. Windows channels that Sigma has no service name for, macOS process rules, and Linux rules other than auditd rules, syslog rules (the `syslog`, `auth`, `sshd`, `sudo`, `cron`, `vsftpd`, `clamav` and `guacamole` services, matched on the message text) and Sysmon for Linux process, network and file rules, are not read by community rules. auditd rules match one audit record at a time: a rule that needs fields from two records of one event (a syscall and its path, say) does not match, though each record is stored with its event's user, session, program and result, and rules that check upper-case names such as `SYSCALL` need auditd's ENRICHED format or `ausearch -i` output. Elastic's audit documents (Auditbeat, Elastic Agent and Filebeat) are turned back into audit records first; from Auditbeat documents that do not keep the original lines, only the event's main record, its EXECVE arguments and its PATH records come back, and the rule key comes back on the main record from the document's tags. A correlation rule's referenced rules must sit in the same rules directory. Shipped rules are original. SigmaHQ packs are not part of the tree, because the Detection Rule License is not accepted ([ADR 0003](docs/adr/0003-sigma-engine.md)).
- A case file cannot be used to recover a password, token, or cookie that matches the redaction patterns. Redaction happens before insert ([ADR 0005](docs/adr/0005-security-model.md)). Command lines, messages, and raw command fields also have passwords given as arguments masked (`-p`, `-Password`, `/P`, `net use ... PASSWORD`, `net user NAME PASSWORD /add`, `ConvertTo-SecureString "..."`, redis-cli's `-a` and `AUTH`), including values wrapped in escaped quotes (`-Password \"...\"`), and so do passwords set in environment variables for the command (`PGPASSWORD=...`, `MYSQL_PWD=...`, `SSHPASS=...`, `REDISCLI_AUTH=...`, or any upper-case name ending in `PASSWORD`, `PASSWD`, `PASS`, `PWD`, `SECRET` or `TOKEN`, other than the working directories `PWD` and `OLDPWD`). A password given with its user name keeps the user name and loses the password: curl's `-u` and `--proxy-user` (`user:PASSWORD`), Samba tools' `-U` (`user%PASSWORD`), targets such as Impacket's `domain/user:PASSWORD@host`, and URLs with user info (`https://user:PASSWORD@host`), which are masked in any text. Scheduled task XML (`TaskContent`), a WMI consumer's `Destination` and a PowerShell module log's `Payload` count as command fields. The marker keeps the flag, so a check that looks for a password written in a command still fires. Cases built before this change keep those passwords until they are ingested again into a new case.
- Two exports of the same action collapse in `events_deduped`. Two different script blocks do not. Identical requests inside the richer file do not collapse just because they share a second.
- The default report and the UI show a page of chains and alerts. `tracewright report --full` writes every chain and alert.
- Inventory records that are not a principal, a role assignment, an application, a Conditional Access policy or an Azure resource are counted and not stored. A role keeps at most 200 member ids, and each list in a policy at most 200 items. A resource keeps its name, type, place, SKU and managed identities, not its properties or tags, which are free-form and can hold connection strings. Only alerts that keep the events a rule matched get snapshot notes; volume and sequence analytics do not. A snapshot is the state when it was exported, which may be before or after the alert, so each note gives the snapshot's date. A policy deleted before the snapshot was taken is not in it and gets no note.
- The web UI binds to `127.0.0.1` with no sign-in, so anyone who can reach the machine's loopback, such as another user on a shared host, can open it. A bind elsewhere needs `--allow-remote` and one access token, which every operator shares; there are no separate accounts or roles. Without `--tls-cert` and `--tls-key` the token and session cookie cross the network in the clear. Ten wrong tokens in a minute pause sign-in for everyone, so a wrong-token flood can lock operators out until it stops. Sessions are kept in memory and end when the server stops.
- Triage records no author, because operators share one token. A status or note on an alert that a later detect run no longer raises (after a rule or tuning change) is kept and counted as triage on removed alerts, not deleted or moved to the new alert. The ECS and OCSF exports do not carry the triage status. Switching cases in the UI changes the case for everyone using that server.
- Hunt queries are SELECT-only and cannot call readers that open other files. They are not a general SQL sandbox against a hostile analyst.
- AWS CloudTrail, Okta, and Google Workspace are read from their own JSON and from Sentinel's tables of the same logs. A Sentinel row is turned back into the vendor's record, so only the columns that map to a vendor field are read, and a row's time is taken as the event's time (`TimeGenerated` for `AWSCloudTrail` and `OktaSystemLogs`, `published` for `Okta_CL`, the activity time for the Workspace tables). Gmail logs exported to BigQuery, Splunk's flattened Google Drive events, and Okta risk-event exports are not read. A CloudTrail policy document is reduced to one flag, whether it allows every action on every resource; the document itself is not stored. Sign-ins with only a password and new device enrollments are not flagged on these sources.
- The agent checks (TW-AGENT-001 and 002, TW-STAGE-001, TW-AI-001) and platform chains skip networks vouched for the identity. An attacker who signs in to the identity provider with a stolen password and MFA, or who works from the same network on 3 days of the case, is vouched like the real user. In a case shorter than 3 days only sign-ins vouch, so pipelines and scanners there can fire. An agent whose turns are spaced like a person's, or that waits more than 2 minutes between turns, is not reported by TW-AGENT-001. These checks were tuned on a synthetic agent data set built for them and have not yet been measured on recorded agent intrusions.
- TW-AGENT-003 knows a fixed list of agent programs, packages, approval flags, web server programs and settings paths. A renamed agent binary, an agent driven through its API from a custom script, or a web server not in the list is missed. On Defender file events the writer is the initiating process; other sources need the writing process's name on the file event. A developer's workstation that runs an agent with approvals off from a script or a scheduler is reported too.
- The agent telemetry checks (TW-AGENT-004 and 005) read only what the agent's own telemetry reports. TW-AGENT-005 needs each tool's arguments in it: Claude Code sends them only with `OTEL_LOG_TOOL_DETAILS=1`, and GenAI instrumentations only when tool arguments are turned on; without them only tool names are seen and nothing fires. It knows a fixed list of credential files and token commands and of upload commands and tool names, so a secret in another file, data sent by a command not in the list, or a send split into a second session is missed, and a developer who reads a `.env` file and then posts data to an outside service within the hour is reported. A post whose every web address is the machine itself is left out. Tracewright reads OTLP as JSON files, as the OpenTelemetry Collector's file exporter writes them, not a live OTLP endpoint, so telemetry reaches it through a collector. Spans other than GenAI and MCP spans are not read. Prompts, responses, tool results and model input and output are never stored, and of a fetched web address only the host and the query's length are kept. Bedrock invocation logs are stored for investigation; no check reads them yet, and they carry no source address. These checks were tested on invented telemetry and on telemetry recorded from Claude Code 2.1.348 itself, run against a lab project with fake credentials while a script stood in for the model, so the tool calls, permission decisions and events are the program's own but the agent's choices were scripted. That run had 6 attack sessions and 7 ordinary ones, five of them using a local MCP server's tools; all 6 attacks alerted and the ordinary sessions did not ([agent lab](docs/evaluation/agent-lab.md)). Claude Code writes no event for a call to a tool that is denied as a whole, so repeated calls to such a tool are not seen; denials by argument rule or hook are. No recorded intrusion by a real agent was available.
- On Azure, TW-AI-001 ties a key listing to later calls by the AI account, so it needs both the Activity Log and the account's request logs (`RequestResponse` diagnostics). Without the request logs, key use is not seen.
- TW-LATERAL-001 reads remote commands from command lines (PsExec and PaExec, `-ComputerName`, `Enter-PSSession`, WMIC `/node:`). A remote command is reported only when a password is written in it or its source host has a high or critical alert within 8 hours before or after it, so the first move from a host that raised nothing is missed. TW-LATERAL-002 reads the target's side: remote desktop sign-ins (Security 4624, logon type 10) and network sign-ins (type 3) followed within 2 minutes by a new service (System 7045 or Security 4697) on the same machine. It reports one only when the sign-in's address, or the workstation it names, or the machine a Sysmon network connection (event 3) ties to that address, has a high or critical alert within 8 hours, so it needs the target's Security log and, for the service form, its System log. WinRM sessions with no command line on the source are not read. The Sysmon checks need Sysmon's process access (10), file create (11), registry (12 to 14) and WMI (19 to 21) events; a Sysmon configuration that drops them leaves those checks blind. The PowerShell script block rules need script block logging (event 4104) and match words in the logged script, so a script that builds those words at run time is missed, and a script that only defines such a function is reported when it is loaded, not when it runs. The LSASS check matches a fixed list of access masks that can read memory, so a tool that asks for an unusual mask is missed.
- Redaction is pattern based. An unusual secret format can be missed, and a non-secret string can be masked.

## Install

Python 3.12 or newer.

Tracewright is not published on PyPI. Install it from a clone:

```bash
python -m venv .venv
source .venv/bin/activate
pip install .            # to use it
pip install -e ".[dev]"  # to work on it
```

To install it on another machine, build a wheel with `pip install build` and `python -m build`, then copy `dist/tracewright-*.whl` there and `pip install` that file. The wheel carries the shipped rules and the web UI.

On Windows the install also brings in `tzdata`, the time zone database that `ingest --text-time-zone` reads zone names from; other systems have their own.

Reading `.evtx` files needs the optional `evtx` package (a Rust parser, MIT or Apache-2.0), which the `dev` extra includes. Otherwise use `pip install ".[evtx]"`. Without it, each `.evtx` file is reported as `evtx_reader_missing` and skipped.

## Quick start

To try it without logs of your own:

```bash
tracewright demo
tracewright serve --case demo
```

`demo` writes four days of invented logs into `cases/demo/demo-logs`, ingests them into a case named `demo`, and runs the shipped detections. The logs hold routine sign-ins, a deploy pipeline and a coding agent run by its owner, plus three intrusions: a password spray against Entra ID that ends in a Global Administrator grant, a Word document that starts encoded PowerShell which then reads LSASS memory, and a leaked cloud key worked in agent-like turns from a new network. It raises 10 alerts and none on the routine activity. Every name, address and key is invented, from `example.com` and the documentation address ranges. It refuses to run over an existing case; `--case NAME` picks another name.

With your own exports:

```bash
tracewright ingest --case lab --input ./exports
tracewright detect --case lab
tracewright detect --case lab --tuning tuning.yaml
tracewright detect --case lab --rules ./my-rules
tracewright hunt --case lab --query "SELECT event_time, event_action, user_name, source_ip FROM events_deduped ORDER BY event_time LIMIT 20"
tracewright report --case lab --format md --output case-report.md
tracewright report --case lab --format json --output case-report.json --full
tracewright report --case lab --format navigator --output case-layer.json
tracewright report --case lab --format ecs --output alerts.ecs.ndjson
tracewright report --case lab --format ocsf --output alerts.ocsf.ndjson
tracewright triage --case lab --alert ALERT_ID --status investigating --note "Checked with the identity team"
tracewright cases
tracewright serve --case lab
```

The UI listens on `http://127.0.0.1:8765/`. Cases are stored under `./cases/`, which is gitignored. Only `ingest` creates a case; the other commands stop with an error when the case name does not exist.

Ingest normalizes records in worker processes when the input is 32 MB or more and the machine has at least 3 CPUs: one process per CPU, less one for reading and writing, up to 8. `--workers N` sets the count, and `--workers 0` keeps everything in one process. The stored rows and the ingest report are the same either way. On a 4-CPU machine a simulated week of 139 MB (339,000 records) loads in about 28 seconds with workers and 66 seconds without (measured December 15, 2026).

## Tuning

A tuning file is YAML. Every key is checked: an unknown key, a malformed entry, or an allow entry wider than the rules below stops `detect` with exit code 1 and leaves the case unchanged.

```yaml
version: 1
domains: [contoso.com]          # added to the domains found in the sign-in logs
identities:
  - user: alex@contoso.com
    also: [abarnes, CONTOSO\abarnes]
suppress:
  - analytic: TW-SPRAY-002
    ip: 10.20.0.0/16
    reason: Load balancer health checks with a bad password
    expires: 2027-06-30
  - analytic: sigma:tw-inbox-rule
    user: svc-archive*
    reason: Archiving service creates rules nightly
severity:
  TW-DEVICECODE-001: low
thresholds:
  TW-SPRAY-002: 10
correlations:
  sigma:tw-corr-logon-fanout:
    timespan: 1h
    condition: {gte: 12}
placeholders:
  dc_ip_addresses: [192.0.2.10, 192.0.2.11]
  Administrators: [adm-*]
```

- `suppress` entries need `analytic`, `reason`, and at least one of `user`, `ip`, or `host`. All given fields must match. `user` and `host` take `*` and `?` wildcards but not a pattern of wildcards alone. `ip` takes an address or a range no wider than /8 (IPv4) or /16 (IPv6). A `host` without a dot also matches a host's short name. `expires` is a date; after it, the entry allows nothing and is listed as expired.
- `severity` sets an analytic's severity to critical, high, medium, low, or info.
- `thresholds` sets the minimum count for TW-CADENCE-001, TW-SPRAY-001, TW-SPRAY-002, TW-SPRAY-003, TW-CRED-001, TW-SPN-002, TW-STORAGE-001, and TW-VAULT-001, from 1 to 1,000,000. Other thresholds are fixed.
- `correlations` changes a Sigma correlation rule, named `sigma:` and its `id`: `timespan` (such as `10m`, `1h` or `2d`, at most 30 days), `condition` (one or more of `gt`, `gte`, `lt`, `lte`, `eq` and `neq` with a number), or both. A condition replaces the rule's whole condition, and the field a `value_count`, `value_sum`, `value_avg` or `value_percentile` rule reads stays the rule's own. `temporal_ordered` rules take a timespan only. An entry that names no correlation rule that loaded stops `detect` with exit code 1, so run once without the file to see rule errors.
- `placeholders` lists, for each placeholder name a rule writes as `%name%`, a value or a list of up to 512 values. A value of only wildcards is refused, because in a rule's filter it would hide every alert the rule raises. A Sigma rule that uses `expand` on a placeholder not listed here fails with a rule error that names it. See [Detections](docs/detections.md).
- The file's name and SHA-256, the alerts each entry allowed (including entries that allowed none), the severity changes, the correlation changes, and the expired entries are stored in the case and shown in the JSON and Markdown reports. Running `detect` again without the file returns to the defaults.

## Test data

Tracewright works on any exports in the formats above and does not depend on one dataset. `scripts/bench_real.py` runs the public attack recordings listed in `benchmarks/` and checks the expected alerts. `data/` is gitignored; do not commit dataset files, excerpts, or derived records.

An earlier evaluation on the AIR-DS-2026-001 corpus (CC BY-NC 4.0) is recorded, with credit, in [docs/evaluation/artex.md](docs/evaluation/artex.md). Tracewright no longer ships a downloader for that corpus. A measurement on the OTRF Security-Datasets recording of MITRE's APT29 emulation is in [docs/evaluation/apt29.md](docs/evaluation/apt29.md). A lab that records Claude Code's own telemetry on scripted sessions, and grades the agent telemetry checks on it, is described in [docs/evaluation/agent-lab.md](docs/evaluation/agent-lab.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Event schema](docs/schema.md)
- [Detections](docs/detections.md)
- [Evaluation labels](docs/evaluation/labels.md)
- [APT29 emulation measurement](docs/evaluation/apt29.md)
- [Agent lab](docs/evaluation/agent-lab.md)
- [ADRs](docs/adr/)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

## Development

```bash
bash scripts/check.sh
```

The script runs formatting, lint, type checking, tests, and `pip-audit`. CI runs the same script.

### Real-recording benchmark

[benchmarks/splunk-attack-data.json](benchmarks/splunk-attack-data.json) pins 84 recordings from Splunk's public [attack_data](https://github.com/splunk/attack_data) library (Apache-2.0) by SHA-256, with the analytics that must alert on each. Nine are known misses and two hold no attack activity. The recordings are not committed.

```bash
python scripts/bench_real.py --download          # fetch into data/attack_data, then run
python scripts/bench_real.py --data DIR          # run against recordings already on disk
```

Each recording is ingested into its own temporary case. The run exits 1 if an expected analytic stops alerting or a quiet recording starts alerting, and 2 if a recording is missing or does not match its hash. A known miss that starts alerting is reported as improved. The samples carry little normal traffic, so this measures catches, not false alarms.

### Agent lab

`scripts/agent_lab.py` runs the `claude` program on thirteen scripted sessions against a lab project with placeholder credentials and a local MCP server, records its OpenTelemetry log events on a local receiver, and checks that the six attack sessions alert and the seven ordinary ones do not. A local stand-in answers in place of the model, so no account is needed. See [docs/evaluation/agent-lab.md](docs/evaluation/agent-lab.md).

```bash
python scripts/agent_lab.py --out /tmp/agent-lab
```

## Licence

MIT. See [LICENSE](LICENSE).
