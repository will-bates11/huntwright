# Alert export: ECS and OCSF

`tracewright report --format ecs` and `--format ocsf` write every alert in the case, one JSON object per line (NDJSON). Text goes through the same secret redaction as the JSON report. The case's events are not exported, only the alerts and a few redacted lines from the events behind each one (see Evidence below). The triage status and notes are not exported; the JSON report gives each alert's status.

## Elastic Common Schema

Each line is an ECS 8.17 document with `event.kind: alert`.

| Tracewright | ECS |
| --- | --- |
| alert id | `event.id` |
| first and last evidence time | `@timestamp` and `event.start`, `event.end` |
| severity | `event.severity`: 1 info, 2 low, 3 medium, 4 high, 5 critical, 0 unknown |
| analytic id, title, description | `rule.id`, `rule.name`, `rule.description` |
| sigma or native | `rule.ruleset` |
| tactics | `threat.tactic.id`, `threat.tactic.name` (TA ids) |
| techniques | `threat.technique.id` (parent), `threat.technique.subtechnique.id` |
| first host and user | `host.name`, `user.name` |
| all hosts, users and addresses | `related.hosts`, `related.user`, `related.ip` |
| evidence count, resources, sessions, tokens | `tracewright.*` (custom fields) |
| evidence lines | `tracewright.evidence` (`kind`, `total`, `events`) |

`event.category` is `intrusion_detection` and `event.type` is `info`. An address that does not parse as IPv4 or IPv6 goes to `tracewright.addresses` instead of `related.ip`, because by default Elasticsearch rejects a whole document when an ip field holds anything else.

## OCSF

Each line is an OCSF 1.5 Detection Finding (`class_uid` 2004, `activity_id` 1 Create, `type_uid` 200401, `status_id` 1 New).

| Tracewright | OCSF |
| --- | --- |
| alert id | `finding_info.uid`, `metadata.uid` |
| title, description | `finding_info.title`, `finding_info.desc`, `message` |
| first and last evidence time | `time`, `start_time`, `end_time`, `finding_info.first_seen_time`, `finding_info.last_seen_time` (epoch milliseconds) |
| severity | `severity_id` with the same numbers as ECS above |
| analytic id | `finding_info.analytic.uid`, with `type_id` 1 (Rule) |
| tactics and techniques | `finding_info.attacks` |
| first host, first user | `device.hostname`, `actor.user.name` |
| hosts, users, resources, addresses | `observables` |
| resources | `resources[].name` |
| addresses, sessions, tokens | `unmapped` |
| evidence count | `count` |
| evidence lines | `evidences[]`, with `unmapped.evidence_kind` and `unmapped.evidence_total` |

An alert stores its tactics and techniques as two lists without saying which goes with which. When an alert has one tactic, each technique entry carries it. Otherwise techniques and tactics are listed as separate `attacks` entries, so no pairing is invented. Technique names are not included; the ids and ATT&CK links are.

## Evidence

Each alert carries up to 5 lines from the events behind it, in the JSON and Markdown reports, both exports, and the web UI (click an alert row). A line holds the time, action, outcome, users, source address, host, target, process and command line, URL path and status, dataset, and the file and line the record came from. Values are redacted again, and each is cut at 300 characters.

- `matched`: the events a rule matched, from the ids the alert stored. Sigma rules and single-event analytics store up to 8 ids; `total` is the alert's evidence count.
- `window`: volume and sequence analytics (sprays, cadence, chains, agent turns) store no ids. Their lines are events from the alert's first to last time that share every kind of entity the alert names (user, address, host, session, token). `total` counts those events, and the lines are the first 4 and the last one. They show what happened around the alert, not the exact events a rule counted.
- `none`: nothing stored matches, and the field is left out.

Command lines in evidence lines are masked again for passwords given as arguments, as at ingest: `-p`, `-Password`, `/P`, `--password=`, MySQL's `-pVALUE`, `ConvertTo-SecureString "..."`, `net use ... PASSWORD /user:...`, `net user NAME PASSWORD /add`, and the password of `redis-cli`, `valkey-cli` and `keydb-cli` given as `-a PASSWORD` or as the command `AUTH [user] PASSWORD` or `HELLO ... AUTH user PASSWORD`. A password set in an environment variable for the command (`PGPASSWORD=...`, `MYSQL_PWD=...`, `SSHPASS=...`, `REDISCLI_AUTH=...`, `$env:PGPASSWORD=...`, or any upper-case name ending in `PASSWORD`, `PASSWD`, `PASS`, `PWD`, `SECRET` or `TOKEN`, other than the working directories `PWD` and `OLDPWD`) is masked too, unless its value names another variable (`$DB_PW`). A password given with its user name is masked and the user name kept: curl's `-u`, `--user`, `-U` and `--proxy-user` (`user:PASSWORD`), the `-U` and `--user` of Samba tools such as `smbclient`, `rpcclient` and `net rpc` (`user%PASSWORD`), a target written `[domain/]user:PASSWORD@host` as Impacket tools take it, and a URL's user info (`scheme://user:PASSWORD@host`), which is masked in any text, not only command lines. A `user:group` pair (`chown`, `docker run -u`), `user@host:path`, a port mapping after `-p` (`docker run -p 8080:80`) and an image pinned by digest (`name:tag@sha256:...`) are kept. This is pattern based. A password passed another way, such as a positional argument to an unknown tool, is shown as logged. A value after `-p` that is a number or a path is kept, so `mkdir -p` and `ssh -p 2222` read normally; any other value after `-p` is masked. `-a` is read as a password only after one of the redis tools, since it means "all" to `ls`, `tar` and others, and `auth` is read as the AUTH command only where redis-cli's command starts, so a key named `auth` is kept.

In OCSF, each line is an `evidences[]` entry named `Matched event` or `Event in the alert window`, with the whole line in `data` and `actor.user.name`, `src_endpoint.ip` (only when the value parses as an address), `device.hostname` and `process.cmd_line` and `process.name` filled where present.

## Checked against

The OCSF output of the APT29 evaluation cases (287 alerts) validates against the Detection Finding model in the `py-ocsf-models` package, which is not a Tracewright dependency. That package requires `technique.name`, which OCSF marks as recommended, so the check filled it in. It also requires `ip`, `name`, `region` and `uid` on every device object, which OCSF does not; the check removed `evidences[].device` before validating, and the other evidence fields validated as written. The ECS output has not been loaded into an Elastic cluster here; field names and types follow the ECS 8.17 reference.
