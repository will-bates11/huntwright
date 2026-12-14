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

Rerun on December 14, 2026 against the same SigmaHQ commit, after Tracewright began reading the System, Application and Defender logs and supporting `fieldref`: 2,393 rules load, 21 of them as partial, and 89 are skipped. Of those, 62 match only on fields Tracewright does not keep, 20 name a log source it does not keep, 6 put a modifier on a keyword list (`'|all'` or `'|re'`), which the runner does not read, and 1 file is over the size limit. Alerts with shipped and SigmaHQ rules are 134 on day 1 and 172 on day 2, and 22 and 26 with shipped rules only. The added alerts include remote PowerShell sessions on both days and a remote logon with explicit credentials on day 2. The table above and the routine alert counts are from the earlier run and were not recounted.

## Known issues

- The day 1 Sysinternals upload is labelled as credential dumping, because its PowerShell record names `procdump` among the unpacked tools.
- Chains list registry keys and `lsass.exe` as resources. Resources do not join alerts.
