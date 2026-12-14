# Detections

Rules ship under `src/tracewright/rules/sigma/`. They are original rules. SigmaHQ content is not vendored: the Detection Rule License is not accepted for this repository ([ADR 0003](adr/0003-sigma-engine.md)). Native analytics are implemented in `src/tracewright/detect/native.py`. Both write the `alerts` table.

## Sigma rules

Supported:

- `logsource.product`, `logsource.service`, `logsource.category`, including Sigma's Windows categories (below)
- Selections as field maps, lists of field maps (any one may match), or keyword lists. A keyword list matches when any word appears in the message, command line, URL path, action, target resource, file path, or the unnamed values of a classic Windows provider (`Data`). Written as a key with no field name, a keyword list also takes `all` (every word must appear), `re`, `cased` and `windash`, as in `'|all': [...]`
- Condition tokens `and`, `or`, `not`, parentheses, `1 of <pattern>`, `all of <pattern>`, and `them`
- Wildcards `*` and `?` in values, with `\*`, `\?` and `\\` for the literal characters; any other backslash, as in a Windows path, is a plain character
- A `null` value, which matches a missing or empty field
- Modifiers `contains`, `startswith`, `endswith`, `re` (with `i`, `m` and `s`), `all`, `gt`, `gte`, `lt`, `lte`, `cidr` (IPv4 and IPv6), `windash`, `cased`, `exists`, `base64`, `base64offset`, `utf16le`, `utf16be`, `utf16` and `wide`
- `fieldref`, which compares a field with another field of the same event, alone or with `contains`, `startswith`, `endswith`, `cased` and `all`

`cidr` is matched by SQL macros built from core DuckDB functions, so it needs no extension download and works offline. An IPv4 network also matches the same address written as IPv4-mapped IPv6 (`::ffff:203.0.113.9`). A missing or malformed address does not match, so a `cidr` filter under `not` keeps rows that have no address. A field that lists several networks parses each address once and compares it with every range, and may list up to 1024 networks.

String comparison is case-insensitive unless the field has `cased`, and `re` is case-insensitive too. Regular expressions run on RE2, so a pattern with lookaround or a backreference fails that rule. Values are bound as parameters. `timeframe` is accepted only with a condition of the form `selection | count() > N` (also `>=`, `<`, `<=`). The count is a tumbling `time_bucket` over that duration, grouped by user, address, and host. Any other `timeframe` or aggregation, and any modifier not listed above (such as `expand`), fails that rule and is skipped. A `fieldref` value names the other field; an empty or missing value on either side never matches, so two blank fields are not equal, and a reference to a field Tracewright does not keep counts as unknown, like any other such field. Sigma hits that are not counts are split when the gap between events for the same user, address, and host is longer than 15 minutes, so one alert does not cover a multi-day span.

### Correlation rules

A rule file can hold several YAML documents separated by `---`, so a correlation rule can sit beside the rules it uses, as the Sigma correlation specification (version 2.1) writes them. Tracewright supports these correlation types:

| Type | Fires when, within the timespan and for one group |
|------|---------------------------------------------------|
| `event_count` | The number of matching events meets the condition. |
| `value_count` | The number of distinct values of `condition.field` meets the condition. |
| `value_sum`, `value_avg` | The sum or average of `condition.field` meets the condition. Values that are not numbers are skipped. |
| `temporal` | Enough of the referenced rules matched, in any order. With no condition, all of them. |
| `temporal_ordered` | Every referenced rule matched, in the order listed. It takes no condition. |

```yaml
title: Failed logon
name: failed_logon
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4625}
  condition: selection
---
title: Many failed logons for one account from one address
correlation:
  type: event_count
  rules: [failed_logon]
  group-by: [TargetUserName, IpAddress]
  timespan: 5m
  condition: {gte: 10}
level: high
```

- `rules` names other rules by `name` or `id`, in the same rules directory. A rule can name another correlation, which counts as one match each time it fires, at the time it fires; the outer rule must group by fields the inner one groups by. Chains go at most 4 deep.
- The condition takes `gt`, `gte`, `lt`, `lte`, `eq` and `neq`. Two of them make a range: `{gt: 100, lte: 200}`.
- `timespan` is a number and `s`, `m`, `h` or `d`, up to 30 days. `timeframe` is read as the same key.
- `group-by` fields must be fields Tracewright keeps. `aliases` gives one group-by name a different field in each rule, by rule name. A match with no value for a group-by field belongs to no group. With no `group-by`, the whole case is one group.
- The condition is checked at every match, against the window of `timespan` that ends at it, so a burst is found wherever it starts. Windows that fire and overlap for the same group become one alert, from the first event of the first window to the last firing match.
- Rules a correlation names feed it and raise no alerts of their own, unless the correlation sets `generate: true`.
- The alert takes the correlation's title, level and tags. Its entities are the group-by values that name a user, address or host, and the user, address and host of its first event.
- A referenced rule that matches more than 200,000 events fails the correlation rather than being sampled. A file holds at most 64 documents, and a correlation names at most 16 rules and groups by at most 8 fields.
- `value_percentile` is not supported, and a rule that uses `count()` cannot feed a correlation. Both fail that rule.

Tracewright ships three correlation rules, each in one file with the base rule it counts. The base rules raise no alerts of their own.

| File | Fires when | Left out |
| --- | --- | --- |
| `correlation_discovery_burst.yml` | 4 or more different discovery tools (`whoami`, `net`, `ipconfig`, `nltest` and the like, or `id`, `uname` and the like on Linux and macOS) start on one host within 10 minutes. | Tools started by the Azure and Google Cloud guest agents. Add your own inventory agents to `cloud_agent`. |
| `correlation_logon_fanout.yml` | One account has successful network or remote desktop logons (4624, type 3 or 10) on 8 or more hosts within 30 minutes. | Computer accounts and anonymous logons. Backup, deployment and monitoring accounts still fire. |
| `correlation_aws_denied_enumeration.yml` | One IAM user or the root user is refused 8 or more different AWS API actions within 10 minutes. | Role sessions, because scanners and single sign-on users work under roles and are refused calls daily. |

To change a threshold or timespan for one environment, list the rule under `correlations` in the tuning file, for example `sigma:tw-corr-logon-fanout: {condition: {gte: 12}}` (see the README's Tuning section). To change anything else, copy the file into your own rules directory and give both documents new `id`s and `name`s before editing it. The shipped copy still runs beside yours unless you pass `--no-default-rules`, which drops every shipped rule.

### Your own and community rules

`detect --rules DIR` runs the Sigma rules under `DIR`, subdirectories included, beside the packaged rules. The option can be repeated. `--no-default-rules` runs only the given directories. A rule whose `id` was already loaded is skipped and reported, so a copy cannot double its alerts. A directory may hold at most 20,000 rule files of at most 1 MiB each, and 64 MiB in all; past that total, the rest are reported as not read. The `detect` output counts rules that failed (`rule_error_count`, with each one and its reason under `rule_errors`) and rules that loaded with fields Tracewright does not keep (`partial_rule_count`, `partial_rules`).

Rules may name fields with Tracewright's dotted names (the schema map) or with the names community rules use for Sysmon, Windows Security, PowerShell and CloudTrail:

| Field | Column |
| --- | --- |
| `CommandLine`, `ScriptBlockText`, `Payload` | `process.command_line` |
| `Image`, `NewProcessName`, `SourceImage` | `process.name` |
| `ParentImage`, `ParentProcessName` | `process.parent.name` |
| `TargetImage`, `TargetObject` | `target.resource` |
| `TargetFilename`, `ImageLoaded`, `FileName` | `file.path` |
| `EventID`, `errorCode` | `event.code` |
| `Computer` | `host.name` |
| `QueryName` | `dns.question.name` |
| `DestinationIp`, `DestinationPort` | `destination.ip`, `destination.port` |
| `IpAddress`, `SourceIp`, `sourceIPAddress` | `source.ip` |
| `SourcePort`, `IpPort` | `source.port` |
| `DestPort` | `destination.port` |
| `Message` | `message` |
| `eventName`, `eventSource` | `event.action`, `cloud.service.name` |
| `userIdentity.arn`, `userAgent`, `awsRegion`, `recipientAccountId` | `user.id`, `user_agent.original`, `cloud.region`, `cloud.account.id` |
| `userIdentity.type` | the identity type kept in `extra` (`IAMUser`, `AssumedRole`, `Root` and so on) |
| `requestParameters.userName`, `responseElements.accessKey.userName` | `user.target.name` |

Windows event log records also keep these fields, each clipped to 1,000 characters, in `extra` under their own names, where rules read them. For Sysmon, Security and PowerShell: `OriginalFileName`, `Details`, `Description`, `ParentCommandLine`, `ParentUser`, `SourceIsIpv6`, `DestinationIsIpv6`, `TargetServerName`, `TargetInfo`, `Level`, `Hashes`, `Hash`, `Product`, `Company`, `Initiated`, `IntegrityLevel`, `ObjectName`, `DestinationHostname`, `ServiceFileName`, `User`, `ObjectType`, `RelativeTargetName`, `PipeName`, `CallTrace`, `GrantedAccess`, `SubjectUserName`, `ContextInfo`, `ProcessName`, `ShareName`, `Signed`, `LogonType`, `TargetUserName`, `AccessMask`, `AccessList`, `AttributeLDAPDisplayName`, `SignatureStatus`, `CurrentDirectory`, `AttributeValue`, `ServiceName`, `AuthenticationPackageName`, `EventType`, `LogonProcessName`, `ObjectClass`, `Signature`, `StartModule` and `StartFunction`. For System, Application and Defender: `Provider_Name`, `Channel`, `Data`, `ImagePath`, `ServiceType`, `StartType`, `AccountName`, `param1` to `param3`, `Binary`, `HiveName`, `DeviceName`, `Origin`, `Caption`, `AppName`, `ExceptionCode`, `NewValue`, `OldValue`, `Value`, `Path`, `Feature_Name`, `SourceName`, `Reason` and `ThreatName`. For the other Windows logs listed below: `RemoteName`, `LocalName`, `Configuration`, `ModifyingApplication`, `ModifyingUser`, `ApplicationPath`, `Action`, `Address`, `ProcessPath`, `PackageFullName`, `PackagePath`, `PackageSourceUri`, `HasFullTrust`, `ErrorCode`, `UserName`, `TaskName`, `FileNameBuffer`, `ProcessNameBuffer`, `ModuleName`, `AppID`, `AppVersion`, `CallingProcess`, `ImageName`, `Operation`, `PossibleCause`, `Query`, `TargetUserSid`, `SidList`, `RequestedPolicy`, `WorkstationName`, `TargetName`, `ServerName`, `ServerAddress`, `RemoteAddress` and `IsatapRouter`. For Security log details and the remaining Sysmon and service fields: `TicketEncryptionType`, `TicketOptions`, `PreAuthType`, `Status`, `SubStatus`, `PrivilegeList`, `Service`, `Keywords`, `SubjectUserSid`, `SubjectDomainName`, `SubjectLogonId`, `LogonId`, `ProcessId`, `ParentProcessId`, `ClientProcessId`, `ImpersonationLevel`, `SamAccountName`, `NewTargetUserName`, `TargetOutboundUserName`, `OldUacValue`, `NewUacValue`, `ObjectDN`, `ObjectServer`, `ObjectValueName`, `Properties`, `AdditionalInfo`, `CertThumbprint`, `ServiceStartType`, `AuditPolicyChanges`, `SubcategoryGuid`, `AuditSourceName`, `ClassName`, `DeviceDescription`, `Application`, `SourceAddress`, `DestAddress`, `FilterOrigin`, `LayerRTID`, `FilterName`, `ProviderContextName`, `TaskContent`, `TaskContentNew`, `TemplateContent`, `NewTemplateContent`, `Contents`, `StartAddress`, `SourceUser`, `SourceHostname`, `FileVersion`, `Type`, `Device`, `Destination`, `Flags`, `process`, `payload`, `State`, `CreationUtcTime`, `PreviousCreationUtcTime`, `SearchFilter`, `subjectName`, `ClientAddress`, `SigningUsed`, `EncyptionUsed` (the SMB server's own spelling) and `DistinguishedName`. These are listed last: when a record has more than 40 fields, these are the first dropped. `TaskContent`, `TaskContentNew`, `Destination` and `payload` hold commands, so passwords given in them as arguments are masked as on a command line.

`Provider_Name` is the event's provider (`Provider Name` in XML and evtx, `SourceName` in Splunk's text and NXLog, `winlog.provider_name` in Elastic, `Source` in Sentinel's Event table). `Data` is the event's unnamed values, joined with spaces, as classic providers in the Application log write them (Elastic's `param1`, `param2` and so on). Defender and some other providers name fields with spaces (`New Value`, `Feature Name`); rules read them with the space removed (`NewValue`) or as an underscore (`Feature_Name`), as SigmaHQ's rules do. Elastic documents keep these fields from `winlog.event_data` and `winlog.user_data`. Sentinel's Event table keeps them from the named values in its `EventData` XML. A record keeps at most 40 such fields and 8,000 characters of `extra` in all; past that, whole fields are dropped, never cut.

Sigma's Windows log source categories select these events:

| Category | Events |
| --- | --- |
| `process_creation` | Sysmon 1, Security 4688 |
| `network_connection`, `dns_query` | Sysmon 3, 22 |
| `image_load`, `driver_load` | Sysmon 7, 6 |
| `process_access`, `create_remote_thread`, `raw_access_thread` | Sysmon 10, 8, 9 |
| `file_event`, `file_delete`, `create_stream_hash` | Sysmon 11, 23 and 26, 15 |
| `file_change`, `file_executable_detected` | Sysmon 2, 29 |
| `registry_event`, `registry_set` | Sysmon 12 to 14, 13 |
| `registry_add`, `registry_delete`, `registry_rename` | Sysmon 12 (`CreateKey`), 12 (`DeleteKey`, `DeleteValue`), 14 |
| `pipe_created`, `wmi_event`, `process_tampering` | Sysmon 17 and 18, 19 to 21, 25 |
| `sysmon_status`, `sysmon_error` | Sysmon 4 and 16, 255 |
| `ps_script`, `ps_module`, `ps_classic_start`, `ps_classic_provider_start` | PowerShell 4104, 4103, 400, 600 |
| `file_access` | Kernel-File 10, 12 and 30; Security 4663 on an object of type `File` |

SigmaHQ writes `file_access` rules for the Microsoft-Windows-Kernel-File ETW provider (channel Microsoft-Windows-Kernel-File/Analytic), whose events 10 (NameCreate), 12 (Create, also an open) and 30 (CreateNewFile) name the file in `FileName`. A Security 4663 on a file records the same open where a SACL audits the folder, so it runs these rules too, with `ObjectName` read as `FileName` and `ProcessName` as `Image`. A 4663 on a registry key does not. The provider names no program, so on its own events `Image` is unknown unless the collector adds `Image` or `ProcessName`: a rule's filter that leaves out programs by folder then cannot clear the event, and it alerts. Windows writes neither source by default: the provider has to be collected through ETW, and 4663 needs the File System audit subcategory and a SACL on the folders to watch. Kernel-File events name local files by device path (`\Device\HarddiskVolume3\...`) and network files under `\Device\Mup\`, so a rule that starts its path with a drive letter or `\\` misses them.

The `file_rename` category is not supported. SigmaHQ's rules for it name `SourceFilename` and `TargetFilename` on Kernel-File rename events, and Tracewright does not map those events to these fields, so the rules fail with an unsupported log source error rather than load and never match.

Linux rules (`product: linux`) of three categories run on Sysmon for Linux, which keeps Sysmon's event IDs and field names:

| Category | Sysmon for Linux event |
|---|---|
| `process_creation` | 1 |
| `network_connection` | 3 |
| `file_event` | 11 |

Sysmon for Linux events are read from event XML exports, flat records whose `Channel` is Linux-Sysmon/Operational, Sentinel's Syslog table (records from the `sysmon` process whose `SyslogMessage` holds the event XML) and Elastic's `sysmon_linux` dataset. They are stored as log product `linux` and service `sysmon`, so Windows rules do not read them; a rule that names no product reads both. Elastic's documents carry only the program's name in `process.name`, so on them a rule that checks `Image` by folder (`/tmp/`) or by its end (`/bash`) misses. Plain syslog text files are not read. Other Linux categories fail with an unsupported log source error, and auditd rules that check raw auditd fields (`type`, `a0`, `SYSCALL` and the like) fail because ingest does not keep those fields.

Windows services are read for these channels, so a rule naming the service runs on their events: `security`, `system`, `application`, `sysmon`, `powershell` and `powershell-classic` (Microsoft-Windows-PowerShell/Operational and Windows PowerShell), `windefend` (Windows Defender), `taskscheduler`, `wmi`, `bits-client`, `firewall-as`, `appxdeployment-server`, `codeintegrity-operational`, `dns-client`, `ntlm`, `msexchange-management`, `applocker`, `dns-server`, `security-mitigations`, `smbclient-security`, `smbclient-connectivity`, `terminalservices-localsessionmanager`, `openssh`, `printservice-admin`, `printservice-operational`, `driver-framework`, `lsa-server`, `shell-core`, `diagnosis-scripted`, `iis-configuration`, `kernel-file` (Microsoft-Windows-Kernel-File/Analytic), `dhcp`, `smbserver-connectivity`, `ldap` (Microsoft-Windows-LDAP-Client/Debug), `bitlocker`, `vhdmp`, `appxpackaging-om`, `appmodel-runtime`, `capi2`, `certificateservicesclient-lifecycle-system`, `kernel-shimengine`, `application-experience`, `ntfs`, `hyper-v-worker`, `kernel-event-tracing`, `sense` and `servicebus-client` (also named `microsoft-servicebus-client`). The channel names are in `WINDOWS_CHANNEL_SERVICES` in `schema.py`. A record from any other channel is stored under the service `event`. A rule for any other Windows service, for a Sigma Windows category on another product (macOS `process_creation`, or a Linux category other than the three above), or for a category Tracewright does not write (`proxy`, `webserver`) fails with an unsupported log source error rather than loading and matching nothing.

A field that is in neither list is unknown. A check on an unknown field compiles to SQL NULL, so it is never what makes a rule fire: it cannot match on its own, and in a filter under `not` it drops the rows it would decide rather than letting them through. A rule that could only match through unknown fields fails, naming them. One that loads with some is listed under `partial_rules`, so a misspelled field in your own rule shows up there.

Ordinary `.aspx` and `.php` paths are not suspicious. The web rule looks for command, traversal, injection, and `shell.aspx` markers.

Shipped rules cover privileged Entra role assignment, Azure RBAC role assignment, Azure VM run command, Graph directory-role and grant changes, application consent, app role grants of directory write permissions (RoleManagement.ReadWrite.Directory and similar) to a service principal, service principal credentials, suspicious web requests (high when the server accepted the request, low in a separate rule when it answered 400 or above), encoded PowerShell (an encoded command flag, or a Base64 decode together with an execution call), credential-dump module names, memory dumps by command-line behavior whatever the binary is named, shells and script hosts started by a web server worker, Kubernetes secret reads, directory replication (4662) property GUIDs or, in Splunk's text rendering, the right's name (not by domain controller computer accounts), inbox rules (high when the rule forwards or redirects mail; medium when it deletes mail, files it in RSS Feeds, RSS Subscriptions, Conversation History, Deleted Items or Junk Email, or marks mail read when it matches words; low otherwise), mailbox forwarding turned on with Set-Mailbox, mail flow rules that copy, blind copy or redirect mail, a domain added to the tenant (medium) or switched to federation (high), application permissions that reach every mailbox or every file (full_access_as_app, Mail.Read, Mail.Send, Files.ReadWrite.All, Sites.FullControl.All and similar), PowerShell script blocks that tamper with AMSI, privileged Windows group membership, storage delegation keys, high or critical Falco severity, a new MFA method registered (medium; `User registered security info`, `Admin registered security info`, and changes of the default method, when they succeed), and an application that adds privileged application permissions to its own required list before anyone consents (medium; the target resource names the permissions, see the schema). Windows rules for intrusions that move between machines cover LSASS opened by another program with rights to read its memory (Sysmon 10, without Windows' own session and service managers or Defender), Mimikatz `lsadump::` and `Invoke-Mimikatz`, forged or injected Kerberos tickets (`kerberos::golden`, `silver`, `ptt`; critical), a service installed by a person rather than a computer or built-in account (4697), a PsExec or PaExec service (4697 or 7045), a WMI event subscription that Windows does not ship (Sysmon 19 to 21, or 5861), a file written to a Startup folder by a shell or script host, a Run or RunOnce value that starts a script host or a program in a user, public or temp folder, the registry keys used to bypass UAC (`Folder`, `ms-settings`, `mscfile` and `exefile` open commands), a new local or domain account (4720, or `net user ... /add`; medium), SDelete started (medium), `net use` mapping a web address, and a program whose name holds a right-to-left override character. PowerShell script block rules cover screen capture (`CopyFromScreen`), keystroke polling (`GetAsyncKeyState`, `GetKeyboardState`), setting a file's creation, write or access time (medium), listing antivirus through `SecurityCenter2` (medium), reading mail through the Outlook application object (medium), turning a native function pointer into a delegate next to memory, thread or function lookup calls or calling a known injection function, importing Windows account, session and share functions with `DllImport` (medium), and `Compress-Archive` writing into AppData, a temp folder, ProgramData or the public profile (medium). `TW-ADCS-001` alerts when Windows event 4887 shows a certificate issued to a different account than the requester.

## Native analytics

Volume analytics group rows into sessions per entity: a session ends when the entity is idle for longer than the gap in the table. An address that sprays on Monday and again on Friday produces two sessions, so one episode does not hide the other.

| Id | What it reports | Default threshold |
| --- | --- | --- |
| TW-CADENCE-001 | One source address produces web, identity, or cloud events at machine speed. DNS, heartbeat, metrics, syslog, and flow are excluded, as are Windows computer accounts (names ending in `$`), which sign in to the domain at machine speed when they start, as are AWS, Google Cloud, Okta and Google Workspace events from a network vouched for their identity (see below). | At least 12 distinct timestamps in one minute, span 5 to 60 seconds, median gap at most 1.2 seconds. Tagged T1595 (active scanning), not valid accounts. |
| TW-SPRAY-001 | Many web requests to a login, sign-in, or oauth path from one address | At least 30 requests in a session (gap 10 minutes) spanning at most 10 minutes |
| TW-SPRAY-002 | Many failed authentications from one address in a short burst. Titled brute force (T1110.001) when every failure is for one account, password spray otherwise. | At least 20 failures in a session (gap 15 minutes) spanning at most 60 minutes |
| TW-SPRAY-003 | Failed sign-ins from one address spread across several accounts | At least 25 failures and 3 accounts in a session (gap 2 hours) |
| TW-SPRAY-004 | Failed sign-ins across many accounts from an address that never signs in successfully in the case | At least 10 accounts in a session (gap 60 minutes) |
| TW-SPRAY-005 | One spray split across many public addresses. Only addresses that never sign in successfully count. A failure counts when its address failed for at least 3 accounts in the episode, or when the account did not sign in interactively anywhere in the next 10 minutes. People who mistype try again within minutes; spray victims do not know a guess was made, so a spray that uses each address once still shows. Non-interactive token refreshes do not count as trying again. Private addresses are left to the per-address analytics. | At least 20 accounts and 5 such addresses in a tenant-wide session (gap 30 minutes), at most 3 failures per account |
| TW-MFA-001 | Repeated MFA denials or timeouts for one user: Entra result codes 500121 and 50158, failed Okta `user.authentication.auth_via_mfa` events, failed AWS console sign-ins that used MFA, and Google Workspace `login_failure` records whose challenge method was a second factor (phone, prompt, code, or key; a password alone does not count) | At least 4 in a session (gap 20 minutes), or 3 from an address the user had never signed in from before, followed within 10 minutes by a successful sign-in from any address |
| TW-KERB-001 | One account requests service tickets (4769) for many services. Computer accounts and krbtgt are excluded. RC4 (encryption type 0x17 or 0x18) is what roasting tools usually ask for; AES is what every client asks for, so AES counts only services the account does not ask for on other days. An account that asks for the same services every day is routine. | At least 5 distinct services with RC4 tickets, or 5 services the account requested on fewer than 3 days of the case, in a session (gap 10 minutes). When the case holds fewer than 3 days of ticket records, 10 distinct services of any type. |
| TW-GRAPH-002 | Read-only Graph enumeration of directory objects by one identity and address. Medium when the address had successful sign-ins on 2 or more earlier days (often an admin export from the office), high otherwise. | At least 100 GET calls across 4 object types (users, groups, devices, service principals, applications, roles, and similar), or 200 across 2 types, in a session (gap 10 minutes). Also 50 across 2 types when the identity used Graph on an earlier day of the case but never read the directory, and the address is not established. |
| TW-VAULT-001 | Key Vault secret list or get from one address | At least 2 in a session (gap 30 minutes) |
| TW-STORAGE-001 | Storage list, blob read, or delegation-key operations from one address | At least 4 in a session (gap 60 minutes) |
| TW-CRED-001 | Secret, credential, password, or Key Vault style reads by one user or address. AWS, Google Cloud, Okta and Google Workspace reads from a vouched network are left out. | At least 8 in a session (gap 15 minutes) |
| TW-CRED-002 | One secret fingerprint seen from two or more networks. Addresses in one IPv4 /24 or the first four groups of an IPv6 address as written count as one network, so a service behind a load balancer or NAT pool is not reported. | In a session (gap 6 hours) |
| TW-CHAIN-001 | One entity moves through foothold, credential access, and privilege change, or a shorter prefix of that order; or through discovery or credential access and then persistence or defence evasion. AWS, Google Cloud, Okta and Google Workspace events are keyed by person (see below), so one chain can span them, and need at least one event from a network not vouched for that person. The alert names that address. | Stages within 45 minutes of each other |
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
| TW-SPN-002 | One account or application creates service principals (`Add service principal`; adding credentials is not counted) for many different names. High when a person did it, medium when an application did (deployment pipelines do this). | At least 5 names in a session (gap 10 minutes) |
| TW-SESSION-001 | One user's successful sign-ins switch to another network and back within 10 minutes, as a stolen session cookie or token used from the attacker's machine while the user keeps working does. Networks are IPv4 /16 and the first three groups of IPv6, compared within one address family. MFA interrupts count as activity on the first network. Private addresses are left out. A pair of networks the user signed in from on 2 or more earlier days of the case is routine. Medium. | A switch and a switch back within 10 minutes; one alert per user session (gap 60 minutes) |
| TW-SPRAY-006 | Okta accounts locked out (`user.account.lock`) from one address, as a spray that trips the lockout policy does. High. | At least 3 accounts in a session (gap 60 minutes) |
| TW-SESSION-002 | One Okta session (`externalSessionId`) used from two or more addresses within 10 minutes, as a stolen session cookie or a phishing proxy relaying the sign-in does. One alert per user per day. High when the addresses are in more than one country, medium otherwise. | Two addresses within 10 minutes in one session |
| TW-AWS-001 | AWS root account console sign-in that succeeded without MFA. High. | One sign-in |
| TW-AWS-002 | `CreateAccessKey` for an IAM user other than the caller. An assumed role's session name and a mail domain are stripped before the names are compared, so people making their own keys are not reported. Medium. | One call |
| TW-AWS-003 | A successful IAM policy write (`CreatePolicy`, `CreatePolicyVersion`, `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`) whose document allows every action on every resource. High. | One call |
| TW-AWS-004 | One principal denied `AssumeRole` repeatedly, as role enumeration does. Medium. | At least 4 denials in 10 minutes |
| TW-AGENT-001 | A session worked in agent turns: bursts of calls under 2 seconds apart, then a pause of 4 seconds or more while the model reads results. Per identity and address, from a network not vouched for the identity. Medium. | Session (gap 30 minutes) with 30 calls, 12 operations, 5 turns, 60% of gaps inside a turn, median pause 5 to 120 seconds |
| TW-AGENT-002 | One identity worked from one address without a break, from a network not vouched for it. Medium. | 300 calls over 12 hours with no gap over 30 minutes |
| TW-STAGE-001 | A privilege grant, new credential or account, weakened defence, or secret read on AWS, Google Cloud, Okta or Google Workspace, made from a public network not vouched for the identity. High. | One change; grouped per identity and address in one hour |
| TW-AI-001 | Cloud AI models invoked after the caller checked or unlocked model access, as stolen keys used to resell model access do, from a network not vouched for the identity. AWS Bedrock: model listings, availability checks, access requests and agreements. Azure OpenAI and AI Services: account key listing or regeneration, model deployment, content filter change. Google Cloud: Vertex AI or Gemini API turned on, an API key created, publisher model lookups, model deployment. On Azure the session is kept per AI account, which ties a key listing by a person to the calls made with that key. High. | 1 access call and 10 invocations in a session (gap 60 minutes), or 50 invocations |
| TW-LATERAL-001 | A Windows command line that runs a command on another machine (PsExec or PaExec `\\host`, `-ComputerName`, `-IPAddress`, `Enter-PSSession`, WMIC `/node:`) with a password written in it, or from a host with a high or critical alert in the 8 hours around it. The target is named as a host, or as an address when the command gives one, so a chain follows the intruder to the next machine. An account passed with `-u`, `-Username` or `/user:` is added as a user. The password is not copied into the alert. High. | One command; grouped per source and target host |
| TW-AGENT-003 | A coding agent or MCP server on a server: started by a web server (IIS, Apache, nginx, PHP, Tomcat, SQL Server) or under a web or service account; run with approvals off (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools` and similar) by a program other than a shell, terminal or editor, such as an install script; or agent settings and instructions (`.claude/`, `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, Cursor, Gemini and Codex settings) written by a web server or into a web root or system folder. Command lines are not copied into the alert. High. | One event; grouped per host, reason and day |
| TW-VENDOR-001 | A source row already marked as an alert. Rows with a rule name, and high or critical rows, stay individual (repeats inside 15 minutes group together). Untitled medium rows roll up to one info summary per dataset per day. | See the severity split |

Entra sign-in interrupts (result codes 50074, 50076, 50079, 50140, 50072, 50097, 50125, 50158, 50199, and 500121) ask for MFA or another step. They are not wrong passwords and are not counted as failures by the spray analytics.

Windows logon events 4624, 4625, 4768, 4771, and 4776 are stored as authentication with the target account and client address, so the spray analytics count RDP and SMB brute force and Kerberos password guessing. A 4768 with status `0x0` is a success and any other status a failure. Domain controllers write client addresses as IPv4-mapped IPv6 (`::ffff:10.0.0.5`); these are stored as the IPv4 address, so they match the same address from other sources. Event 4769 names the requesting account and the service, and keeps the ticket encryption type in `extra`. Events 4886 and 4887 take the requester and the SAN UPN from `EventData`, which is what `TW-ADCS-001` compares. For Azure Activity, `event.action` is the provider operation (`OperationNameValue`, for example `MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE`) when the record has one; the display name moves to the message. Directory audit records keep the names of the properties they changed, not the values, in `extra.ModifiedProperties`; values can hold credential material. The one exception is `RequiredResourceAccess`, whose permission ids are compared old against new to name privileged permissions an application added.

Shipped rules for AWS CloudTrail cover CloudTrail stopped or deleted (high), an MFA device deactivated or deleted, a KMS key disabled or scheduled for deletion, and any activity by the root account. Shipped rules for Okta cover an API token created, MFA factors removed or reset, and an identity provider created or activated (high). Okta ThreatInsight detections (`security.threat.*`) are stored as vendor alerts and reported by TW-VENDOR-001. The generic authentication analytics (TW-SPRAY-002 to 005, TW-CRED-002) also read sign-ins from these sources.

### Stages and vouched networks on AWS, Google Cloud, Okta and Google Workspace

These sources name each operation exactly, so their attack stages come from a fixed list in `src/tracewright/detect/stages.py`: discovery (IAM, Organizations and SSO listings, `GetCallerIdentity`, secret and parameter listings, Bedrock model listings, the Okta admin console), credential access (secret, parameter and password reads), privilege change (policy attachments, inline policies that allow everything, trust policy changes, Okta and Workspace admin role grants), persistence (new users, keys, login profiles, identity providers, Okta API tokens and apps, factor resets, Workspace domain-wide delegation), defence evasion (logging, GuardDuty, Config, KMS and MFA changes, Okta policy and zone changes, Workspace 2-step verification changes), execution (SSM commands, Lambda invocation, new instances), and collection (S3 object reads, DynamoDB scans, snapshots, Drive downloads and Takeout). Only successful calls count, except discovery.

Google Cloud methods are matched on the last part of `methodName`: discovery (listings and reads on IAM, Resource Manager, Cloud Asset and Service Usage, IAM policy reads and permission tests, secret listings), credential access (secret version reads, service account token, ID token and signing calls), privilege change (an IAM policy change that adds a privileged role, see the schema), persistence (service account keys and accounts, workload identity providers, instance metadata changes, storage HMAC keys, API keys), defence evasion (log sink, exclusion, bucket and log deletions or changes, and Logging, Monitoring or Security Command Center turned off), and collection (Cloud Storage object reads). The Microsoft markers do not apply to these sources.

The person key is the lower-cased user name. An AWS SSO session is named after the person's mail address, which joins it to their Okta and Workspace activity. Other assumed-role sessions collapse to the role, because pipelines and instances get a new session name for every run.

A network (an IPv4 /24, or the first four groups of an IPv6 address as written) is vouched for an identity when the identity signed in to the identity provider from it (Okta `user.session.start`, Workspace `login_success`, or an Entra interactive sign-in, all successful), or used it on 3 or more distinct days in the case. A single sign-on hop into an app does not vouch: a stolen session makes those without a password.

Privileged cloud changes include directory role assignment, Azure `roleAssignments/write`, VM run command, Global Administrator and the other privileged directory roles listed in the Entra rule, and Graph directory-role URLs.

TW-SPRAY-001 to 004 read the `events` table. The other analytics, cadence included, read `events_deduped`; cadence counts distinct timestamps, so copies of one request from two exports count once either way.

## Tuning

`detect --tuning FILE` reads a YAML tuning file (format in the README). Thresholds in the table above marked as counts for TW-CADENCE-001, TW-SPRAY-001, TW-SPRAY-002, TW-SPRAY-003, TW-CRED-001, TW-SPN-002, TW-STORAGE-001, and TW-VAULT-001 can be changed there; the defaults are the values shown. So can the timespan and condition of any Sigma correlation rule, under `correlations`. Allow entries and severity changes are applied after all analytics run and before routine repeats are folded, so an allowed alert does not count toward a `Recurring` alert. A tuning file that fails to load stops detection before the case is changed.

## Linking accounts across sources

Before alerts are correlated, each user name is reduced to a key. `DOMAIN\name` becomes `name`, and `name@domain` becomes `name` when `domain` is an organization domain: a mail domain that at least 5 distinct accounts signed in with successfully in the case, or one listed under `domains` in the tuning file. Other domains keep the full name, so a guest `alex@partner.com` does not join a local `alex`. Names ending in `$`, built-in names (Administrator, Guest, krbtgt, SYSTEM, and similar), and Windows service domains (NT AUTHORITY, NT SERVICE, IIS APPPOOL, and similar) are never shortened. `identities` in the tuning file joins names that differ. Keys are used only to group alerts into chains and to match `user` allow entries; stored alerts keep the names the logs used.

## Routine repeats

When one analytic fires for the same identity (user, else address, else host) on 3 or more days in a case, those alerts fold into one low alert titled `Recurring: ...` that keeps the span, the evidence count, and up to 8 evidence ids. Backup jobs, controllers, and sync accounts repeat daily; most intrusions in a case do not.

An occurrence from a public source address that the identity used on no other day is kept as its own alert at its original severity, because a stolen account doing routine work from a new place is not routine. Private, loopback, and link-local addresses are ignored for this check because they change daily for pods and DHCP clients. A long-running intrusion that repeats from the same addresses every day is still folded, so the folded alert stays an alert rather than being dropped.

## Result limits

Each Sigma rule keeps at most 20,000 alert groups. A rule that reaches the limit is listed under `truncated_rules` in the `detect` output, so a capped result does not look complete.

## ATT&CK tags

Tags on rules use Sigma's `attack.<tactic>` and `attack.tNNNN` form. The chain view lists tactics in the order the member alerts were first seen. Technique ids are stored without the `attack.` prefix, for example `T1098.003`.
