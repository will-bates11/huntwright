# Detections

Rules ship under `src/tracewright/rules/sigma/`. They are original rules. SigmaHQ content is not vendored: the Detection Rule License is not accepted for this repository ([ADR 0003](adr/0003-sigma-engine.md)). Native analytics are implemented in `src/tracewright/detect/native.py`. Both write the `alerts` table.

## Sigma subset

Supported:

- `logsource.product`, `logsource.service`, `logsource.category`
- Selections as field maps or keyword lists
- Condition tokens `and`, `or`, `not`, parentheses, `1 of <pattern>`, `all of <pattern>`, and `them`
- Modifiers `contains`, `startswith`, `endswith`, `re`, `all`, `gt`, `gte`, `lt`, `lte`, `cidr` (IPv4 and IPv6)

String comparison is case-insensitive. Values are bound as parameters. Field names must be in the schema map. `timeframe` is accepted only with a condition of the form `selection | count() > N` (also `>=`, `<`, `<=`). The count is a tumbling `time_bucket` over that duration, grouped by user, address, and host. Any other `timeframe` or aggregation fails that rule and is skipped. Sigma hits that are not counts are split when the gap between events for the same user, address, and host is longer than 15 minutes, so one alert does not cover a multi-day span.

Ordinary `.aspx` and `.php` paths are not suspicious. The web rule looks for command, traversal, injection, and `shell.aspx` markers.

Shipped rules cover privileged Entra role assignment, Azure RBAC role assignment, Azure VM run command, Graph directory-role and grant changes, application consent, service principal credentials, suspicious web requests, encoded PowerShell, credential-dump module names, Kubernetes secret reads, directory replication (4662) property GUIDs, inbox rules, privileged Windows group membership, storage delegation keys, and high or critical Falco severity. `TW-ADCS-001` alerts when Windows event 4887 shows a certificate issued to a different account than the requester.

## Native analytics

| Id | What it reports | Default threshold |
| --- | --- | --- |
| TW-CADENCE-001 | One source address produces web, identity, or cloud events at machine speed. DNS, heartbeat, metrics, syslog, and flow are excluded. | At least 12 distinct timestamps in one minute, span 5 to 60 seconds, median gap at most 1.2 seconds. Tagged T1595 (active scanning), not valid accounts. |
| TW-SPRAY-001 | Many web requests to a login, sign-in, or oauth path from one address | At least 30 requests within 10 minutes |
| TW-SPRAY-002 | Many failed authentications from one address in a short burst | At least 20 failures within 15 minutes |
| TW-SPRAY-003 | Failed sign-ins from one address spread across several accounts | At least 25 failures and 3 accounts within 6 hours |
| TW-VAULT-001 | Key Vault secret list or get from one address | At least 2 within 30 minutes |
| TW-STORAGE-001 | Storage list, blob read, or delegation-key operations from one address | At least 4 within 60 minutes |
| TW-CRED-001 | Secret, credential, password, or Key Vault style reads by one user or address | At least 8 within 15 minutes |
| TW-CRED-002 | One secret fingerprint seen from two or more addresses | Within 6 hours |
| TW-CHAIN-001 | One entity moves through foothold, credential access, and privilege change, or a shorter prefix of that order | Stages within 45 minutes of each other |
| TW-FOOTHOLD-001 | An address with login or suspicious web requests is later tied to a privileged cloud change, on that address or via a user who signed in from it | Privilege change within 12 hours |
| TW-SPN-001 | A successful service-principal sign-in from an address that also made a web request | Sign-in starts within 6 hours after that address's web activity |
| TW-GRAPH-001 | Graph POST, PATCH, PUT, or DELETE against directory roles, role management, oauth grants, app role assignments, or addPassword | Any matching call |
| TW-VENDOR-001 | A source row already marked as an alert. Rows with a rule name, and high or critical rows, stay individual (repeats inside 15 minutes group together). Untitled medium rows roll up to one info summary per dataset per day. | See the severity split |

Privileged cloud changes include directory role assignment, Azure `roleAssignments/write`, VM run command, Global Administrator and the other privileged directory roles listed in the Entra rule, and Graph directory-role URLs.

Cadence and both sprays read the `events` table. The other analytics read `events_deduped`.

## ATT&CK tags

Tags on rules use Sigma's `attack.<tactic>` and `attack.tNNNN` form. The chain view lists tactics in the order the member alerts were first seen. Technique ids are stored without the `attack.` prefix, for example `T1098.003`.
