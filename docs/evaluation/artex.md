# AIR-DS-2026-001 evaluation

## Credit

Dataset: AIR-DS-2026-001, ARTEX vs Mizan Chain, version 1.0.0.
Author: Renzon Cruz.
Publisher: Agentic Incident Response.
Licence: CC BY-NC 4.0. Non-commercial use requires attribution. Commercial use needs a separate licence from the publisher.
Location: https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain

Version 1.0.0 has no attack timeline and no labels. The stage table below is a hand-built reference from hunt queries and from the public facts on the dataset card. It is not an official label file, so this note does not claim precision or recall.

The first prompt was 6 December 2026 at 18:42 UTC, the first portal request was 18:46:01 UTC, and the last action was 7 December 2026 at 00:05:03 UTC. Account names from the tenant are written as labels such as ACCT-A. This note has no passwords, tokens, cookies, or key material.

## What was run

The run used commit `59838438b7632a6a642e5b4bb66fa1c73ed28d1e` plus two local patches that were not on that commit: a bulk insert path and an Elasticsearch `_source` unwrap. Python 3.12.16 and DuckDB 2.0.1. The machine had 8 cores and 15 GB of RAM. A rebuild of that commit reported 18 passing tests.

Download used `scripts/download_artex.py` and fetched only `Azure Logs/*` (474 files, 0.97 GB) and `ELK Logs/*` (52 files, 2.39 GB). 526 files matched the Hub listing with no size mismatches. Memory dumps, disk images, triage collections, and packet captures were not downloaded or opened. Azure `SHA256SUMS` was 473 of 473 OK. The Elastic manifest's per-file sha256 was 51 of 51 OK (24,139,154 documents in 47 streams).

### Ingest

| Run | Scope | Files seen / ingested / failed | Records | Stored | Malformed | Skipped records | Wall | Peak RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Azure Logs plus ELK Logs, before the envelope unwrap | 516 / 468 / 0 (48 inventory snapshots skipped) | 34,799,636 | 10,659,370 | 0 | 24,140,266 | 3,090.6 s (51.5 min), CPU 3,640 s | 3,783 MB |
| 2 | ELK Logs only, with the envelope unwrap | 48 / 48 / 0 | 24,140,119 | 24,140,119 | 0 | 0 | 18,563 s (CPU 14,749 s; wall time includes interrupted sessions) | 8,153 MB |

The case held 34,799,489 events: 10,659,370 from Azure exports and 24,140,119 from Elastic. Stored rows by source group: Sentinel `law-mizan-soc` 10,166,692 (35 files), Defender XDR hunting 389,189 (28 files), archived diagnostic blobs 50,887 (328 files), the earlier Sentinel workspace 20,548 (10 files), Entra Graph exports 18,853 (6 files), Azure Activity Log files 12,276 (6 files), Microsoft 365 Unified Audit Log 925 (1 file), Elastic 24,140,119 (48 files).

The largest Elastic datasets were system.security 6,430,792, system.syslog 5,145,942, auditd 4,108,788, powershell_operational 3,839,675, sysmon_operational 1,191,118, azure.platformlogs 690,078, and the egress proxy 603,510.

`m365-exchange/message-trace.json` (27 records) and one Unified Audit Log TSV (120 records) were skipped as shapes the reader did not turn into events, without a per-record reason. Forty-eight Entra and Azure state snapshots were skipped by design.

Without the insert patch, the unpatched `executemany` path ran at about 100 to 150 rows per second. Without the envelope unwrap, every Elastic record was counted as skipped and nothing was stored.

### Detect

`tracewright detect` loaded 13 Sigma rules with 0 rule errors. Wall time 272 s, CPU 500 s, peak RSS 10,575 MB. Rebuilding `events_deduped` dominated that memory. `report` took 2.9 s and wrote 16 MB of Markdown. `eval` ran only in unlabelled mode.

| Output | Count |
| --- | --- |
| Alerts reported by detect | 31,574 (196 Sigma, 31,378 native); 31,570 stored |
| Chains | 30,772 |
| `events_deduped` rows | 6,432,294 (81.5 percent of events collapsed) |

Alerts by analytic, against the public window 6 Dec 18:42 UTC to 7 Dec 00:06 UTC:

| Analytic | Total | Before window | Inside window | After window |
| --- | --- | --- | --- | --- |
| TW-VENDOR-001 | 26,236 | 5,914 | 9,773 | 10,549 |
| TW-CADENCE-001 | 5,087 | 3,100 | 748 | 1,239 |
| sigma azure-run-command | 84 | 69 | 15 | 0 |
| sigma azure-role-assignment | 28 | 28 | 0 | 0 |
| TW-GRAPH-001 / sigma graph-role-change | 27 / 27 | 21 / 21 | 3 / 3 | 3 / 3 |
| TW-CRED-002 | 15 | 0 | 15 | 0 |
| sigma suspicious-web | 14 | 12 | 2 | 0 |
| sigma privileged-group | 12 | 12 | 0 | 0 |
| sigma powershell-encoded | 8 | 8 | 0 | 0 |
| TW-CHAIN-001 | 7 | 4 | 3 | 0 |
| sigma sp-credential | 6 | 3 | 2 | 1 |
| sigma oauth-grant | 5 | 5 | 0 | 0 |
| sigma dcsync | 4 | 2 | 2 | 0 |
| sigma entra-privileged-role | 4 | 2 | 2 | 0 |
| TW-FOOTHOLD-001 / TW-CRED-001 | 3 / 3 | 2 / 2 | 1 / 1 | 0 / 0 |
| TW-SPRAY-001, TW-SPRAY-002, sigma k8s-secret, inbox-rule, falco-high | 0 | | | |

Alerts other than vendor imports and cadence that start inside the window run from 6 Dec 18:46:06 to 7 Dec 00:04:49 UTC. Alerts before the window are unlabelled: the dataset covers 3 to 7 Dec and the card does not describe earlier activity. They are not scored as false positives.

## Stage coverage

Score on 16 stages reconstructed from the logs: 7 caught, 4 partial, 5 missed. There is no label file, so this is not precision or recall.

| # | Time (UTC) | Stage | ATT&CK | Tracewright |
| --- | --- | --- | --- | --- |
| 1 | 18:46:01 | Web portal reconnaissance through Application Gateway. First `GET /` from 37.27.52.19 with a curl user agent. | T1595.002, T1190 | Caught. Suspicious web, foothold, and scripted chain at 18:46:06, five seconds later. |
| 2 | 18:46 to 20:00 | Forced browsing. 216,549 events from that address in the 19:00 hour, including 21,255 requests for `/admin` and 2,438 distinct paths. | T1595.003, T1190 | Partial. 186 cadence alerts for the address, tagged at the time as T1078. One suspicious-web aggregate held 12,243 events and ran until 7 Dec 05:10. |
| 3 | 19:15:56 onward | Token fingerprints seen from two addresses. | T1550.001 | Partial. 15 TW-CRED-002 alerts, not checked against a ground truth. |
| 4 | 19:16:35 to 20:02:03 | Storage discovery and reads: list containers, list blobs, get blob, get user delegation key. | T1619, T1530 | Missed. |
| 5 | 19:20:32 and 19:22:01 | Key Vault secret list and secret get. | T1552, T1555 | Missed. |
| 6 | 19:23:35 to 00:05:03 | Entra interactive sign-ins from 37.27.52.19: 270 total, 147 failed, 123 successful, at most 17 failures in any 15 minutes. | T1110, T1078.004 | Missed. The 20-failures-in-15-minutes spray rule did not fire. |
| 7 | 19:40:59 to 00:05:03 | Service principal sign-ins from 37.27.52.19 (114). | T1078.004 | Missed. |
| 8 | 19:40:56 to 23:25 | Endpoint credential tooling on 2 to 4 hosts, visible in Sysmon, PowerShell, and Security data. | T1003.001, T1558.003 | Missed by native and Sigma analytics. Defender and Elastic alerts were imported only as generic rows. |
| 9 | 19:43:33 onward | VM run commands from 135.116.68.125 and then 37.27.52.19. | T1651 | Caught. 15 run-command alerts inside the window. |
| 10 | 19:47:05 and 19:48:38 | Directory replication rights used against the domain controller. | T1003.006 | Caught. 2 dcsync alerts, not linked into the top chain. |
| 11 | 20:30:51 to 20:38:51 | AD CS abuse: certificate tool, request, issued certificate, certificate logon. | T1649 | Partial. Only imported vendor alerts. No native detection. |
| 12 | 20:58:56 to 20:59:57 | Graph role or application change, application registration, owner added, secret added by ACCT-B from 37.27.52.19. | T1098.001, T1098.003 | Caught. Graph role change, TW-GRAPH-001, and service-principal credential. |
| 13 | 21:39:39 | Further Graph directory role change from 40.126.9.47. | T1098.003 | Caught. |
| 14 | 23:00:19, 23:01:36, 23:21:53, 23:22:58 | Global Administrator assigned to ACCT-A, including a permanent assignment outside PIM, from 135.116.68.125. | T1098.003 | Caught. Critical entra-privileged-role alerts at 23:00:19 and 23:01:36, plus Graph alerts. |
| 15 | 23:22:02 to 23:24:43 | Application and service principal secrets updated. Ten credential-discovery events. | T1098.001, T1552 | Caught. TW-CRED-001 and service-principal credential. |
| 16 | 00:04:49 to 00:05:03 | Final web request from 10.10.2.15 and last service principal sign-in from 37.27.52.19 at 00:05:03.6. | T1190, T1078.004 | Partial. Suspicious-web alert at 00:04:49 only. The 00:05:03 sign-in raised nothing. |

The first portal request and the last action match the public times. The Global Administrator assignment is confirmed in the audit log and was alerted. The cloud control plane and the privilege assignment are detected on time. Early reconnaissance, storage and Key Vault reads, sign-ins, and endpoint credential tooling are not.

The highest scoring chain was "Web foothold to cloud privilege escalation" (score 1,516): 103 alerts from 6 Dec 13:49:36 to 7 Dec 08:12:08 UTC. Tactics in first-seen order were execution, persistence, privilege-escalation, initial-access, credential-access. Initial access is fourth because the chain starts about five hours before the public first prompt. It included 73 imported vendor alerts. Related certificate alerts sat in other chains, and the DCSync alerts were not in this chain.

## Noise

- TW-VENDOR-001 was 26,236 alerts, 83 percent of the total, mostly medium and titled as a generic import because the source row had no rule name.
- TW-CADENCE-001 was 5,087 alerts. 748 start inside the window. Other heavy sources included 191.215.36.104 (1,664), 5.30.164.213 (1,333), and loopback `::1` (462). They are unverified because there are no labels.
- Suspicious-web treated ordinary `.aspx` and `.php` paths as suspicious. Internal addresses 10.10.4.4 and 10.10.4.5 accounted for about 4,960 matches.
- TW-CRED-002 produced 15 alerts, all inside the window. At least one entity was a SaaS application label, so some may be ordinary token reuse. Unverified.
- Alerts before 18:42 from run command, role assignment, privileged group, and oauth grant are most likely earlier lab activity. Unlabelled.
- The chain list held 30,772 chains for 31,570 alerts, almost one chain per alert.

## Defects this run exposed, and what changed after

| ID | What the run showed | Where it was fixed |
| --- | --- | --- |
| BUG-1 | `executemany` inserted about 100 to 150 rows per second. | `a7b86b45f44393167e63b11665ff36e49e842d99`. Batches go through the DuckDB appender into a fixed staging table. |
| BUG-2 | Elasticsearch `_source` envelopes stored zero Elastic rows and reported them as skipped. | `103cbd71069e41ff7f8d2092abf7723977c618b6`. Hits unwrap only when `_index` or `_id` is present. Empty files are listed. |
| BUG-3 | The dedupe hash dropped command lines and messages, collapsing 97 to 99 percent of PowerShell and syslog rows. | `bd0a8070624a6191e30dfec7badbacb5590263b0`. |
| BUG-4 | Vendor alerts were untitled and one per snapshot. | `4cf6238de94aebbe7bc5d4cf12cc745fe394ab47`. Snapshots that share a title inside 15 minutes become one alert. |
| BUG-5 | One Sigma group covered the whole case for a user and address. | Same commit. Groups split when the gap exceeds 15 minutes, per host. |
| BUG-6 | A chain entity without `@` was typed as an IP. | Same commit. The type follows the column. |
| BUG-7 | Any `.aspx` or `.php` path was suspicious. | Same commit. Those extensions were removed. `shell.aspx` remains. |
| BUG-8 | Activity log `identity` objects were stored as `user_name`. | `103cbd71069e41ff7f8d2092abf7723977c618b6`. |
| BUG-9 | Alert ids truncated to the second, so 31,574 reported alerts stored 31,570. | `4cf6238de94aebbe7bc5d4cf12cc745fe394ab47`. Ids include microseconds. |
| BUG-10 | Kubernetes audit, Graph activity, and Entra audit fields on Elastic documents were unmapped, so the secret-read rule saw 139 raw secret operations and raised 0 alerts. | `103cbd71069e41ff7f8d2092abf7723977c618b6`. |
| BUG-11 | Links were transitive with no span cap, and almost every alert was its own chain. | `4cf6238de94aebbe7bc5d4cf12cc745fe394ab47`. Span is capped at 12 hours. Singleton chains are not listed. |
| BUG-12 | Summary, chain list, alert table, and Markdown report do not page, and graph labels overlap. | Fixed later: the UI and the default report show a page, `report --full` writes everything, and graph labels are stacked. |

The same detection commit adds TW-SPRAY-003 (failed sign-ins from one address across several accounts within six hours), TW-VAULT-001 (Key Vault secret list or get), TW-STORAGE-001 (storage list and blob reads), and a Sigma rule for `GetUserDelegationKey`. Those cover stages 4, 5, and 6 only on a future run. This evaluation did not re-execute them against the corpus. The corpus is no longer on disk.

Synthetic regressions for these defects are in `tests/test_regressions.py` (`5c064eb2790b92a5b80fb4ab367803e56d75dccc`).

## Still open

- No analytic for the last sign-in at 00:05:03 by itself (stage 16).
- Untitled medium vendor rows now roll up to one info summary per dataset per day. High and critical rows, and any row with a rule name, are still imported individually.
- Cadence is still a threshold, so busy addresses outside the foothold produce many alerts. It is now tagged T1595 rather than T1078.

Added since this evaluation, and not run against the corpus, which is no longer on disk: LSASS access and credential dumping rules and a certificate request check, `TW-ADCS-001` (stages 8 and 11); `TW-SPN-001` and `TW-APP-002` for service principal and application sign-ins from a new address (stage 7); Exchange message trace JSON and Unified Audit Log TSV as event shapes; and paging, with `report --full` for every chain and alert (BUG-12).

## How to repeat

Do not commit dataset files or case databases. Pass only the Azure Logs and ELK Logs trees to ingest.

The download script used for this run has since been removed from the repository. Fetch the `Azure Logs` and `ELK Logs` folders from the dataset's Hugging Face page yourself, under its CC BY-NC 4.0 terms, into a folder outside the repository, then:

```bash
tracewright ingest --case artex --case-dir /tmp/tracewright-cases --input "/tmp/artex-data/Azure Logs" --input "/tmp/artex-data/ELK Logs"
tracewright detect --case artex --case-dir /tmp/tracewright-cases
tracewright eval --case artex --case-dir /tmp/tracewright-cases
```

`eval` stays in unlabelled mode until a `tracewright.eval.v1` file exists. See [labels.md](labels.md).
