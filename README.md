# Huntwright

[![CI](https://github.com/will-bates11/huntwright/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/will-bates11/huntwright/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/will-bates11/huntwright)](https://github.com/will-bates11/huntwright/releases/latest)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)
[![Platforms: Linux and Windows](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-lightgrey.svg)](#install)
[![Coverage: 90% or more](https://img.shields.io/badge/coverage-%E2%89%A5%2090%25-brightgreen.svg)](https://github.com/will-bates11/huntwright/blob/main/CONTRIBUTING.md#gate)
[![Checked with ruff and mypy](https://img.shields.io/badge/checked%20with-ruff%20%7C%20mypy-informational.svg)](scripts/check.sh)

Huntwright finds and investigates intrusions in log exports you already have. Point it at a folder of Windows, Linux, cloud, identity, SaaS or AI agent logs; it normalizes them into one case file, runs Sigma rules and its own analytics, joins the alerts into attack chains mapped to MITRE ATT&CK, and gives you a web UI, SQL hunting and reports to work the case.

It runs on your machine. Nothing is uploaded, and secrets found in the logs are redacted before they are stored.

![A chain of five alerts, from a password spray to an LSASS read, with the entities they share](https://raw.githubusercontent.com/will-bates11/huntwright/main/docs/images/ui-chain.png)

## What it does

- **Reads many log formats into one model.** Windows event logs, auditd and syslog, Microsoft Sentinel, Entra ID, Microsoft 365, Azure, AWS CloudTrail, Google Cloud, Okta, Kubernetes, GitHub and more, normalized into ECS-aligned events in one DuckDB file per case.
- **Detects with Sigma and with analytics.** 85 original Sigma rules ship with it, your own or community Sigma rules run beside them, and 50 native analytics cover what a single-event rule cannot: sprays, request cadence, Kerberoasting, token reuse, lateral movement and privilege changes.
- **Looks for agent-driven attacks.** Machine-speed request cadence, scripted tool chains, sessions worked in agent turns, and coding agent or MCP telemetry that shows credential reads followed by data leaving the machine.
- **Builds the story.** Alerts that share a user, host, address, session or token become one chain with a timeline and ATT&CK tactics. `CONTOSO\alex` in Windows logs and `alex@contoso.com` in Entra ID join one chain when the domain is one of the organization's.
- **Supports the investigation.** Triage status and notes on each alert, read-only SQL over the events, and reports as Markdown, JSON, an ATT&CK Navigator layer, ECS or OCSF.
- **Fits your environment.** A tuning file suppresses known activity with a reason and an expiry date, and changes severities and thresholds.

## Quick start

You need Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install huntwright
```

Then build the sample case and open it:

```bash
huntwright demo
huntwright serve --case demo
```

`demo` writes four days of invented logs, ingests them, and runs the shipped detections. The logs hold routine activity plus three intrusions: a password spray against Entra ID that ends in a Global Administrator grant, a Word document that starts encoded PowerShell which then reads LSASS memory, and a leaked cloud key worked in agent-like turns from a new network. It raises 10 alerts, and none on the routine activity:

```text
Raised 11 alerts:
  2026-11-05 02:00  high      Password guessing followed by a successful sign-in
  2026-11-05 02:00  high      Password spray against many accounts
  2026-11-05 02:09  critical  Entra privileged directory role assigned
  2026-11-05 03:00  high      Encoded PowerShell that downloads or runs code
  2026-11-05 03:02  high      Process opened LSASS memory for reading
  2026-11-05 05:00  medium    Session worked in agent turns from an unfamiliar network
  2026-11-05 05:00  high      Machine-speed request cadence
  2026-11-05 05:00  high      Scripted tool chain across attack stages
  2026-11-05 05:01  high      Machine-speed request cadence
  2026-11-05 05:02  high      Machine-speed request cadence
  2026-11-05 05:05  high      Sensitive change from a network the identity never used
```

The UI is at `http://127.0.0.1:8765/`. Every name, address and key in the demo is invented.

## Use your own logs

```bash
huntwright ingest --case lab --input ./exports     # normalize exports into a case
huntwright detect --case lab                       # run the rules and analytics
huntwright serve --case lab                        # open the UI
```

Logs that sit in an S3 bucket or an Azure storage account need no export step: copy the days you want with `aws s3 sync` or `az storage blob download-batch` and ingest the folder. See [Pulling logs from cloud storage](https://github.com/will-bates11/huntwright/blob/main/docs/cloud-storage.md).

Cases are stored under `./cases/`, which is gitignored. Only `ingest` creates a case. The other commands:

| Command | What it does |
| --- | --- |
| `detect --rules DIR` | Run your own or community Sigma rules beside the shipped ones |
| `detect --tuning FILE` | Apply suppressions, severities and thresholds for your environment |
| `hunt --query SQL` | Run a read-only query over the events |
| `report --format md\|json\|navigator\|ecs\|ocsf` | Write a report, an ATT&CK Navigator layer, or alerts for a SIEM |
| `triage --alert ID --status ... --note ...` | Set an alert's status or add a note |
| `operator --name NAME --role analyst` | Make an access token for one operator of a shared UI |
| `cases` | List cases with their open alert counts |
| `eval --labels FILE` | Score the alerts against a label file |

## Supported logs

| Area | Sources |
| --- | --- |
| Windows | Security, Sysmon, PowerShell, System, Application, Defender and about 40 other event logs, as `.evtx`, XML, Splunk's text rendering, or flat JSON from NXLog and Windows Event Forwarding |
| Linux | auditd, syslog files (`auth.log`, `secure`, `messages`, `journalctl` output) and Sysmon for Linux |
| Microsoft cloud | Sentinel and Log Analytics tables, Defender XDR advanced hunting, Entra ID sign-in and audit logs, the Microsoft 365 Unified Audit Log, Azure Activity Log, Exchange message trace |
| Other cloud and identity | AWS CloudTrail, Google Cloud audit logs, Google Workspace, Okta |
| Platforms and SaaS | Kubernetes audit, Falco, GitHub, Atlassian Data Center (Bitbucket, Jira, Confluence), OpenCanary |
| Applications | Error logs from Java, Spring Boot, Tomcat, Python, Django, Rails and Node.js, as text or JSON |
| AI agents and models | Claude Code and OpenTelemetry GenAI and MCP records in OTLP JSON, Amazon Bedrock invocation logs |
| Carriers | Elastic NDJSON, Splunk search exports, `.jsonl` and `.gz` files |

Entra ID and Azure directory snapshots load as inventory, so an alert can say whether an account was already privileged. Malformed records are counted and reported without stopping the run, and memory dumps, disk images and packet captures are refused by path.

The exact formats, file names and fields are in [What is implemented](https://github.com/will-bates11/huntwright/blob/main/docs/capabilities.md) and the [log source catalog](https://github.com/will-bates11/huntwright/blob/main/docs/schema.md#log-source-catalog).

## Investigate

The alert table shows each alert's severity, analytic and triage status. Open a row for the events behind it, its status changes and its notes.

![The alert table with one alert opened, showing the matched event, who changed its status, and a triage note](https://raw.githubusercontent.com/will-bates11/huntwright/main/docs/images/ui-alerts.png)

The controls above the table search the whole case by title, analytic, account or address, filter by status and severity, and sort by time or severity. Here it shows the alerts still open, most severe first:

![The alert table filtered to open alerts and sorted with the most severe first](https://raw.githubusercontent.com/will-bates11/huntwright/main/docs/images/ui-alerts-open.png)

The hunt box runs one read-only `SELECT` over the case. The same query works from the command line with `huntwright hunt`.

![A hunt query that counts failed sign-ins by source address](https://raw.githubusercontent.com/will-bates11/huntwright/main/docs/images/ui-hunt.png)

When the case is ready to hand over:

```bash
huntwright report --case lab --format md --output case-report.md
huntwright report --case lab --format navigator --output case-layer.json
huntwright report --case lab --format ocsf --output alerts.ocsf.ndjson
```

Reports show up to 5 redacted lines from the events behind each alert. See [Alert export](https://github.com/will-bates11/huntwright/blob/main/docs/export.md).

## Working as a team

The UI binds to `127.0.0.1` with no sign-in. To share a case with colleagues, run it on a shared machine:

```bash
huntwright serve --case lab --allow-remote --host 0.0.0.0 --tls-cert cert.pem --tls-key key.pem
```

A remote bind requires an access token, printed at start or read from `--token-file`. That one token is shared by everyone who uses the UI.

For a team, give each person their own token. `huntwright operator` prints a new token once, and the entry to add to an operators file:

```bash
huntwright operator --name dana --role analyst
huntwright serve --case lab --allow-remote --host 0.0.0.0 --operators operators.yml --tls-cert cert.pem --tls-key key.pem
```

```yaml
operators:
  - name: dana
    role: analyst
    token_sha256: "3f0c..."
  - name: eli
    role: viewer
    token_sha256: "9a41..."
```

Each person signs in with their own token, and the header shows who is signed in:

![The sign-in page, asking for an access token](https://raw.githubusercontent.com/will-bates11/huntwright/main/docs/images/ui-sign-in.png)

![The case header with the signed-in operator's name and a sign out button](https://raw.githubusercontent.com/will-bates11/huntwright/main/docs/images/ui-operator.png)

An `analyst` can triage and hunt; a `viewer` can only read. Each status change and note records who made it. Removing a person's entry ends their access at once, without a restart and without affecting anyone else. The file holds digests, not tokens, and must only hold digests of tokens the `operator` command made.

A viewer sees the same alerts, status changes and notes, with each status shown as text and no note box or hunt panel:

![The alert table as a viewer sees it, with each status as text and no note box](https://raw.githubusercontent.com/will-bates11/huntwright/main/docs/images/ui-viewer.png)

Huntwright reads exports rather than connecting to a live SIEM. That is tracked in the [open issues](https://github.com/will-bates11/huntwright/issues).

## Tuning

A YAML tuning file adapts the detections to one environment without editing rules:

```yaml
version: 1
suppress:
  - analytic: HW-SPRAY-002
    ip: 10.20.0.0/16
    reason: Load balancer health checks with a bad password
    expires: 2027-06-30
severity:
  HW-DEVICECODE-001: low
thresholds:
  HW-SPRAY-002: 10
```

Every suppression needs a reason, and the report lists which alerts each entry allowed. The full format is in [Tuning](https://github.com/will-bates11/huntwright/blob/main/docs/tuning.md).

## Security

- Secret-shaped values (tokens, passwords, cookies, keys) are redacted before they reach the case file. A case cannot be used to recover them.
- Hunt queries are `SELECT`-only and cannot open other files.
- Log records are treated as untrusted input. The runtime dependencies are DuckDB and PyYAML.
- A case file still holds account names, addresses and actions. Treat `cases/` like evidence.

See [SECURITY.md](https://github.com/will-bates11/huntwright/blob/main/SECURITY.md) for the model and how to report a vulnerability, and [ADR 0005](https://github.com/will-bates11/huntwright/blob/main/docs/adr/0005-security-model.md) for the reasoning.

## Limitations

Huntwright is a detection and investigation aid, not a guarantee. The most important limits:

- **Thresholds are heuristics.** They miss a slow operator and they fire on legitimate automation such as a build pipeline. Tune them for your environment.
- **It reads exports, not live streams.** It suits investigations and retrospective hunts, not round-the-clock monitoring.
- **Coverage is uneven.** Shipped rules are strongest on Windows, Entra ID, Microsoft 365, Azure, AWS, Okta and Google. Other sources have a smaller set and rely more on your own Sigma rules.
- **Redaction is pattern based.** An unusual secret format can be missed, and a harmless string can be masked.
- **The agent checks are young.** They were tuned on synthetic data and on recorded Claude Code sessions with scripted choices, not on a recorded intrusion by a real agent.

Every known gap, analytic by analytic, is listed in [Limitations](https://github.com/will-bates11/huntwright/blob/main/docs/limitations.md).

## Install

Python 3.12 or newer, on Linux or Windows.

```bash
pip install huntwright            # to use it
pip install "huntwright[evtx]"    # to read .evtx files as well
```

To work on it, clone the repository and install it in place:

```bash
git clone https://github.com/will-bates11/huntwright
cd huntwright
pip install -e ".[dev]"
```

Reading `.evtx` files needs the optional `evtx` package (a Rust parser, MIT or Apache-2.0), which the `evtx` and `dev` extras include. Without it, each `.evtx` file is reported as `evtx_reader_missing` and skipped. On Windows the install also brings in `tzdata`, the time zone database that `ingest --text-time-zone` reads zone names from; other systems have their own.

For a machine with no access to PyPI, download the wheel from the [releases page](https://github.com/will-bates11/huntwright/releases/latest) and `pip install` that file. The wheel carries the shipped rules and the web UI; its dependencies still have to be installed.

## Development

```bash
bash scripts/check.sh
```

The script runs formatting, lint, type checking, the tests with a 90% coverage floor, and `pip-audit`. CI runs the same script on Linux and Windows. See [CONTRIBUTING.md](https://github.com/will-bates11/huntwright/blob/main/CONTRIBUTING.md).

Two further checks measure the detections rather than the code, and are described in [Evaluation](https://github.com/will-bates11/huntwright/blob/main/docs/evaluation/README.md):

- `scripts/bench_real.py` runs 84 public attack recordings from Splunk's attack_data library and checks the expected alerts.
- `scripts/agent_lab.py` records Claude Code's own telemetry on thirteen scripted sessions and checks that the six attack sessions alert and the seven ordinary ones do not.

## Documentation

- [What is implemented](https://github.com/will-bates11/huntwright/blob/main/docs/capabilities.md): every format, analytic and feature in detail
- [Limitations](https://github.com/will-bates11/huntwright/blob/main/docs/limitations.md)
- [Detections](https://github.com/will-bates11/huntwright/blob/main/docs/detections.md) and [Tuning](https://github.com/will-bates11/huntwright/blob/main/docs/tuning.md)
- [Architecture](https://github.com/will-bates11/huntwright/blob/main/docs/architecture.md) and [Event schema](https://github.com/will-bates11/huntwright/blob/main/docs/schema.md)
- [Alert export](https://github.com/will-bates11/huntwright/blob/main/docs/export.md)
- [Pulling logs from cloud storage](https://github.com/will-bates11/huntwright/blob/main/docs/cloud-storage.md): CloudTrail in S3 and Azure diagnostic exports
- [Evaluation](https://github.com/will-bates11/huntwright/blob/main/docs/evaluation/README.md): benchmarks, the agent lab and past measurements
- [Decision records](https://github.com/will-bates11/huntwright/tree/main/docs/adr/)
- [Changelog](https://github.com/will-bates11/huntwright/blob/main/CHANGELOG.md), [Contributing](https://github.com/will-bates11/huntwright/blob/main/CONTRIBUTING.md), [Security](https://github.com/will-bates11/huntwright/blob/main/SECURITY.md)

## Licence

MIT. See [LICENSE](https://github.com/will-bates11/huntwright/blob/main/LICENSE).
