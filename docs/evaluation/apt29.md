# APT29 emulation (OTRF Security-Datasets)

This is a measurement on a recorded intrusion, not a labelled score. The data is the OTRF Security-Datasets recording of MITRE's APT29 ATT&CK evaluation emulation, run by hand: day 1 (196,081 events from SCRANTON and NASHUA) and day 2 (587,286 events from UTICA, the domain controller NEWYORK, and SCRANTON). The events are Windows Security, Sysmon and PowerShell records written flat by NXLog through Logstash. The steps are the 20 steps of MITRE's published emulation plan, matched to the recording by their commands and times. The data is not part of the repository.

## Result

| | Day 1 | Day 2 |
| --- | --- | --- |
| Alerts | 20 | 25 |
| Alerts not tied to an emulation step | 0 | 0 |
| Chains | 1, across both hosts | 1, across all three hosts |
| Steps with at least one alert | 10 of 10 | 10 of 10 |
| Ingest, detect | 26 s, 5 s | 88 s, 12 s |

Every step has at least one alert. Steps 2, 7, 12, 13, 17 and 19 are found only by the PowerShell script block rules: archiving files into AppData (2), screen capture and keystroke polling (7), timestamp changes and antivirus listing (12), Windows account and session functions imported with `DllImport` (13), reading mail through Outlook (17), and the reflective loader that ran SDelete from memory (19). Several of these match the implant's function library when it is loaded, which is earlier than the step that uses it. The step 19 hit joins an earlier memory injection alert on the same host, because the two are less than 15 minutes apart.

Before the PowerShell script block rules, 14 of the 20 steps had alerts. Before the flat Windows reader, every record was stored as an Elastic document with no host, user or process, and detection raised nothing.

## With the SigmaHQ Windows rules added

Run with `detect --rules` pointed at a SigmaHQ checkout (commit 97a340d, not part of the repository). Of its 2,426 Windows rules, 2,120 load fully and 18 load as partial. The rest are reported and skipped: 194 name a log source Tracewright does not keep (mostly the System and Application logs and Defender's own log), 91 match only on fields Tracewright does not keep, and 3 use `fieldref`.

| | Day 1 | Day 2 |
| --- | --- | --- |
| Alerts, shipped rules only | 20 | 25 |
| Alerts, shipped and SigmaHQ rules | 125 | 162 |
| Alerts from routine activity | 17 | 17 |
| Detect | 35 s | 61 s |

Most of the added alerts name the same steps in more detail, such as Mimikatz by name, the sdclt UAC bypass, WMI persistence, the WebDAV drive mapping, timestamp changes and the new account. The routine alerts are logoff events, root certificate updates, the Azure guest agent reading LSASS and Defender writing its own settings. Every step still has at least one alert.

Rerun on December 14, 2026 against the same SigmaHQ commit, after Tracewright began reading the System, Application and Defender logs and supporting `fieldref` and keyword lists with modifiers: 2,399 rules load, 21 of them as partial, and 83 are skipped. Of those, 62 match only on fields Tracewright does not keep, 20 name a log source it does not keep, and 1 file is over the size limit. Alerts with shipped and SigmaHQ rules are 134 on day 1 and 172 on day 2, and 22 and 26 with shipped rules only. The added alerts include remote PowerShell sessions on both days and a remote logon with explicit credentials on day 2. The table above and the routine alert counts are from the earlier run and were not recounted.

A later rerun the same day, after Tracewright began keeping the Security log and other fields those 62 rules check: 2,461 rules load, 16 of them as partial, and 21 are skipped (20 for log source, 1 over the size limit). Alerts with shipped and SigmaHQ rules are 143 on day 1 and 183 on day 2; shipped rules alone are unchanged at 22 and 26. Most of the 20 added alerts follow the attack: LSASS access by PowerShell and by the renamed credential dumper, WinRM connections on port 5985, password policy enumeration on the domain controller, raw disk access, a privileged service control manager operation, and PowerShell started by the WMI provider host. Eight are the Azure guest agent starting `cmd.exe` from `C:\WindowsAzure\Packages`, which SigmaHQ's elevated shell rule reports on any Azure virtual machine, and one is `csrss.exe` opening LSASS. This rerun first found 6 passwords kept in PowerShell module log payloads written inside escaped quotes; those are now masked, and the stored case has none.

Rerun from scratch on December 15, 2026, with both days ingested again by the current code and the same SigmaHQ commit. Shipped rules alone raise 22 alerts on day 1 and 26 on day 2, unchanged. With the SigmaHQ Windows rules, 2,487 rules load, 14 of them partial, and 1 fails because it needs Sysmon's file rename category, which Tracewright does not keep. Alerts are 142 on day 1 and 182 on day 2, one fewer each day than the run before. The alert that went is SigmaHQ's alternate PowerShell host rule matching PowerShell records that have no `ContextInfo` at all; a check for any value no longer matches a field the record lacks. Ingest took 25 and 85 seconds, detection with shipped rules 5 and 12 seconds, and detection with the SigmaHQ rules added 51 and 103 seconds. Steps were not matched to alerts again by hand.

## Known issues

- The day 1 Sysinternals upload is labelled as credential dumping, because its PowerShell record names `procdump` among the unpacked tools.
- Chains list registry keys and `lsass.exe` as resources. Resources do not join alerts.
