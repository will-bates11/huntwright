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

## Known issues

- The day 1 Sysinternals upload is labelled as credential dumping, because its PowerShell record names `procdump` among the unpacked tools.
- Chains list registry keys and `lsass.exe` as resources. Resources do not join alerts.
