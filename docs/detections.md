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

Shipped rules cover privileged Entra role assignment, Azure RBAC role assignment, Azure VM run command, Graph directory-role and grant changes, application consent, app role grants of directory write permissions (RoleManagement.ReadWrite.Directory and similar) to a service principal, service principal credentials, suspicious web requests (high when the server accepted the request, low in a separate rule when it answered 400 or above), encoded PowerShell (an encoded command flag, or a Base64 decode together with an execution call), credential-dump module names, memory dumps by command-line behavior whatever the binary is named, shells and script hosts started by a web server worker, Kubernetes secret reads, directory replication (4662) property GUIDs or, in Splunk's text rendering, the right's name (not by domain controller computer accounts), inbox rules (high when the rule forwards or redirects mail), mailbox forwarding turned on with Set-Mailbox, mail flow rules that copy, blind copy or redirect mail, a domain added to the tenant (medium) or switched to federation (high), application permissions that reach every mailbox or every file (full_access_as_app, Mail.Read, Mail.Send, Files.ReadWrite.All, Sites.FullControl.All and similar), PowerShell script blocks that tamper with AMSI, privileged Windows group membership, storage delegation keys, and high or critical Falco severity. `TW-ADCS-001` alerts when Windows event 4887 shows a certificate issued to a different account than the requester.

## Native analytics

Volume analytics group rows into sessions per entity: a session ends when the entity is idle for longer than the gap in the table. An address that sprays on Monday and again on Friday produces two sessions, so one episode does not hide the other.

| Id | What it reports | Default threshold |
| --- | --- | --- |
| TW-CADENCE-001 | One source address produces web, identity, or cloud events at machine speed. DNS, heartbeat, metrics, syslog, and flow are excluded. | At least 12 distinct timestamps in one minute, span 5 to 60 seconds, median gap at most 1.2 seconds. Tagged T1595 (active scanning), not valid accounts. |
| TW-SPRAY-001 | Many web requests to a login, sign-in, or oauth path from one address | At least 30 requests in a session (gap 10 minutes) spanning at most 10 minutes |
| TW-SPRAY-002 | Many failed authentications from one address in a short burst. Titled brute force (T1110.001) when every failure is for one account, password spray otherwise. | At least 20 failures in a session (gap 15 minutes) spanning at most 60 minutes |
| TW-SPRAY-003 | Failed sign-ins from one address spread across several accounts | At least 25 failures and 3 accounts in a session (gap 2 hours) |
| TW-SPRAY-004 | Failed sign-ins across many accounts from an address that never signs in successfully in the case | At least 10 accounts in a session (gap 60 minutes) |
| TW-SPRAY-005 | One spray split across many public addresses. Only addresses that never sign in successfully count. A failure counts when its address failed for at least 3 accounts in the episode, or when the account did not sign in interactively anywhere in the next 10 minutes. People who mistype try again within minutes; spray victims do not know a guess was made, so a spray that uses each address once still shows. Non-interactive token refreshes do not count as trying again. Private addresses are left to the per-address analytics. | At least 20 accounts and 5 such addresses in a tenant-wide session (gap 30 minutes), at most 3 failures per account |
| TW-MFA-001 | Repeated MFA denials or timeouts for one user (result codes 500121 and 50158) | At least 4 in a session (gap 20 minutes), or 3 from an address the user had never signed in from before, followed within 10 minutes by a successful sign-in from any address |
| TW-KERB-001 | One account requests service tickets (4769) for many services. Computer accounts and krbtgt are excluded. RC4 (encryption type 0x17 or 0x18) is what roasting tools usually ask for; AES is what every client asks for, so AES counts only services the account does not ask for on other days. An account that asks for the same services every day is routine. | At least 5 distinct services with RC4 tickets, or 5 services the account requested on fewer than 3 days of the case, in a session (gap 10 minutes). When the case holds fewer than 3 days of ticket records, 10 distinct services of any type. |
| TW-GRAPH-002 | Read-only Graph enumeration of directory objects by one identity and address. Medium when the address had successful sign-ins on 2 or more earlier days (often an admin export from the office), high otherwise. | At least 100 GET calls across 4 object types (users, groups, devices, service principals, applications, roles, and similar), or 200 across 2 types, in a session (gap 10 minutes). Also 50 across 2 types when the identity used Graph on an earlier day of the case but never read the directory, and the address is not established. |
| TW-VAULT-001 | Key Vault secret list or get from one address | At least 2 in a session (gap 30 minutes) |
| TW-STORAGE-001 | Storage list, blob read, or delegation-key operations from one address | At least 4 in a session (gap 60 minutes) |
| TW-CRED-001 | Secret, credential, password, or Key Vault style reads by one user or address | At least 8 in a session (gap 15 minutes) |
| TW-CRED-002 | One secret fingerprint seen from two or more addresses | In a session (gap 6 hours) |
| TW-CHAIN-001 | One entity moves through foothold, credential access, and privilege change, or a shorter prefix of that order | Stages within 45 minutes of each other |
| TW-FOOTHOLD-001 | An address with login or suspicious web requests is later tied to a privileged cloud change, on that address or via a user who signed in from it | Privilege change within 12 hours |
| TW-SPN-001 | A successful service-principal sign-in from an address that also made a web request | Sign-in starts within 6 hours after that address's web activity |
| TW-GRAPH-001 | Graph POST, PATCH, PUT, or DELETE against directory roles, role management, oauth grants, app role assignments, or addPassword | Any matching call |
| TW-APP-001 | A federated identity credential added to an application, from a Graph write to `federatedIdentityCredentials` or a directory audit record whose modified properties name it. It lets an outside identity provider sign in as the app. High when a person made the change, medium when an application did (deployment pipelines do this as routine work). | Any successful change; records from one address within 10 minutes become one alert |
| TW-APP-002 | An application signs in from an address it had not used earlier in the case, within 7 days of a secret, certificate, federated credential, or consent change on that app. High when a person made the change, medium when another application did (usually a rotation pipeline). | First sign-in from the address after the change |
| TW-PS-001 | PowerShell started with `-EncodedCommand` or any prefix of it (`-e`, `-enc`, `-ec`). The command is decoded and reported when it downloads and runs code, downloads in a hidden window, decodes and runs a second payload, is obfuscated, tampers with AMSI, or was started by Office, a script host, a web server, or SQL Server. Before matching, ticks are dropped, joined string pieces are glued back, character codes are turned back into text, and literal base64 payloads are decoded and, when gzip or deflate compressed, unpacked (at most 4 payloads and 1 MB each). Obfuscation is ticks inside words, many joined pieces, character codes, a command spelled from an environment string, XOR decoding, or a compressed payload: two of them, or one alongside a download or run. Management agents that run encoded inventory commands are not reported, and neither is a deployment agent (CcmExec, Intune) that downloads and runs an installer over HTTPS from the organization's own mail domains, taken as domains at least 5 accounts sign in with.  PowerShell with a readable command line that names a download (`DownloadString`, `WebClient`, `Invoke-WebRequest`, `Invoke-RestMethod`, BITS) gets the same tests on the command line itself, and is also reported when it downloads with the execution policy set to Bypass or Unrestricted. A risky parent alone is not enough for a readable command. | Starts on one host within 30 minutes become one alert |
| TW-KERB-002 | One account requests RC4 service tickets (encryption type 0x17 or 0x18) for one to four services run by user accounts, as tools that roast one account at a time do. Computer accounts on either side and krbtgt are left out, and so are services that 5 or more accounts requested RC4 tickets for in the case (legacy services that only speak RC4). Five or more services is TW-KERB-001. Medium. | Any such ticket; one alert per session (gap 10 minutes) |
| TW-OWNER-001 | An account made another account an owner of an application or service principal. An owner can add credentials and sign in as the application. Creating an application logs its creator as owner, so an account adding itself is left out. Medium. | Any; one alert per actor session (gap 60 minutes) |
| TW-ANCHOR-001 | A user's on-premises anchor (`SourceAnchor`, the immutableId) changed in a directory audit record by an account other than the directory sync account. A forged federation token can then sign in as that user. Medium. | Any; one alert per actor session (gap 60 minutes) |
| TW-MAIL-001 | One application (by AppId) read mail (`MailItemsAccessed`) in 5 or more mailboxes. Medium, because backup, archiving and eDiscovery tools do the same. | 5 mailboxes in a session (gap 60 minutes) |
| TW-TOOL-001 | Requests whose user agent names an Azure attack tool. The list is kept to tools with a documented default user agent, currently AzureHound. Keyed on the user, or on the address when the log names no user (Graph activity logs often do not). | Any request; one alert per session (gap 60 minutes) |
| TW-DEVICECODE-001 | A successful sign-in through the device code flow (`authenticationProtocol` is `deviceCode`), the step that device code phishing ends with. Medium, because administrators who use command line tools sign in this way too. | Any success; one alert per user session (gap 60 minutes) |
| TW-UA-001 | One user from one address presents 4 or more operating systems in sign-in user agents within 10 minutes, as tools that try each client type against conditional access do (MFASweep, for example). Families are Windows Phone, Android, iOS, Windows, macOS, ChromeOS, and Linux. | 4 families in a session (gap 10 minutes) spanning at most 10 minutes |
| TW-VENDOR-001 | A source row already marked as an alert. Rows with a rule name, and high or critical rows, stay individual (repeats inside 15 minutes group together). Untitled medium rows roll up to one info summary per dataset per day. | See the severity split |

Entra sign-in interrupts (result codes 50074, 50076, 50079, 50140, 50072, 50097, 50125, 50158, 50199, and 500121) ask for MFA or another step. They are not wrong passwords and are not counted as failures by the spray analytics.

Windows logon events 4624, 4625, 4771, and 4776 are stored as authentication with the target account and client address, so the spray analytics count RDP and SMB brute force. Event 4769 names the requesting account and the service, and keeps the ticket encryption type in `extra`. Events 4886 and 4887 take the requester and the SAN UPN from `EventData`, which is what `TW-ADCS-001` compares. For Azure Activity, `event.action` is the provider operation (`OperationNameValue`, for example `MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE`) when the record has one; the display name moves to the message. Directory audit records keep the names of the properties they changed, not the values, in `extra.ModifiedProperties`; values can hold credential material.

Privileged cloud changes include directory role assignment, Azure `roleAssignments/write`, VM run command, Global Administrator and the other privileged directory roles listed in the Entra rule, and Graph directory-role URLs.

Cadence and TW-SPRAY-001 to 004 read the `events` table. The other analytics read `events_deduped`.

## Routine repeats

When one analytic fires for the same identity (user, else address, else host) on 3 or more days in a case, those alerts fold into one low alert titled `Recurring: ...` that keeps the span, the evidence count, and up to 8 evidence ids. Backup jobs, controllers, and sync accounts repeat daily; most intrusions in a case do not.

An occurrence from a public source address that the identity used on no other day is kept as its own alert at its original severity, because a stolen account doing routine work from a new place is not routine. Private, loopback, and link-local addresses are ignored for this check because they change daily for pods and DHCP clients. A long-running intrusion that repeats from the same addresses every day is still folded, so the folded alert stays an alert rather than being dropped.

## Result limits

Each Sigma rule keeps at most 20,000 alert groups. A rule that reaches the limit is listed under `truncated_rules` in the `detect` output, so a capped result does not look complete.

## ATT&CK tags

Tags on rules use Sigma's `attack.<tactic>` and `attack.tNNNN` form. The chain view lists tactics in the order the member alerts were first seen. Technique ids are stored without the `attack.` prefix, for example `T1098.003`.
