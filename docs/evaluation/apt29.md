# APT29 emulation (OTRF Security-Datasets)

This is a measurement on a recorded intrusion, not a labelled score. The data is the OTRF Security-Datasets recording of MITRE's APT29 ATT&CK evaluation emulation, run by hand: day 1 (196,081 events from SCRANTON and NASHUA) and day 2 (587,286 events from UTICA, the domain controller NEWYORK, and SCRANTON). The events are Windows Security, Sysmon and PowerShell records written flat by NXLog through Logstash. The steps are the 20 steps of MITRE's published emulation plan, matched to the recording by their commands and times. The data is not part of the repository.

## Result

| | Day 1 | Day 2 |
| --- | --- | --- |
| Alerts | 15 | 18 |
| Alerts not tied to an emulation step | 0 | 0 |
| Chains | 1, across both hosts | 1, across all three hosts |
| Steps with at least one alert | 8 of 10 | 6 of 10 |
| Ingest, detect | 26 s, 5 s | 88 s, 12 s |

Steps with alerts: 1 (payload whose name hides its extension), 3 (UAC bypass), 4 (SDelete and the Sysinternals tools), 5 (service and Startup folder persistence), 6 (LSASS read), 8 (PsExec to NASHUA with a password on the command line), 9 (SDelete on NASHUA), 10 (encoded PowerShell when the persistence fired), 11 (Run key and encoded stager), 14 (UAC bypass, Mimikatz), 15 (WMI subscription), 16 (remote command to the domain controller and the krbtgt dump), 18 (`net use` to web storage), and 20 (golden ticket, new account, remote command to SCRANTON).

Steps without alerts: 2 (file collection and compression), 7 (screen capture, clipboard, keystrokes, exfiltration), 12 (timestomping and antivirus discovery), 13 (local enumeration), 17 (mail collection), and 19 (SDelete loaded in memory rather than started as a program). These run inside PowerShell and leave script block records, which no shipped rule reads for these behaviors.

Before the flat Windows reader, every record was stored as an Elastic document with no host, user or process, and detection raised nothing.

## Known issues

- The day 1 Sysinternals upload is labelled as credential dumping, because its PowerShell record names `procdump` among the unpacked tools.
- Chains list registry keys and `lsass.exe` as resources. Resources do not join alerts.
