# Alert export: ECS and OCSF

`tracewright report --format ecs` and `--format ocsf` write every alert in the case, one JSON object per line (NDJSON). Text goes through the same secret redaction as the JSON report. The case's events are not exported, only the alerts.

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

An alert stores its tactics and techniques as two lists without saying which goes with which. When an alert has one tactic, each technique entry carries it. Otherwise techniques and tactics are listed as separate `attacks` entries, so no pairing is invented. Technique names are not included; the ids and ATT&CK links are.

## Checked against

The OCSF output of the APT29 evaluation cases (287 alerts) validates against the Detection Finding model in the `py-ocsf-models` package, which is not a Tracewright dependency. That package requires `technique.name`, which OCSF marks as recommended, so the check filled it in. The ECS output has not been loaded into an Elastic cluster here; field names and types follow the ECS 8.17 reference.
