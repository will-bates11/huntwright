"""Windows events written flat, with their EventData fields beside EventID and Channel.

NXLog, Windows Event Forwarding exports and public intrusion datasets use this shape,
often after a Logstash hop that adds @timestamp and a collector host. Covers reading
those records, the Sysmon, Security and PowerShell checks they feed, and commands run
on another machine. Each attack has a benign look-alike that must stay quiet. Every
value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from tracewright.detect.native import remote_command
from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.normalize import normalize
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 9, 0, 0)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
HOST = "WKS01.corp.example"


def _flat(code: int, when: datetime, channel: str = SYSMON, **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "EventID": code,
        "Channel": channel,
        "Hostname": HOST,
        # The collector's own name and arrival time, which must not be read as the event's.
        "host": "collector-01",
        "@timestamp": (when + timedelta(minutes=7)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "EventTime": when.strftime("%Y-%m-%d %H:%M:%S"),
    }
    if channel == SYSMON:
        # The collector names the Sysmon service's own account on every Sysmon record.
        record["AccountName"] = "SYSTEM"
        record["UtcTime"] = when.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    record.update(fields)
    return record


def _start(when: datetime, image: str, command: str, user: str = "CORP\\alee") -> dict:
    return _flat(1, when, Image=image, CommandLine=command, User=user, Message=command)


def _detect(tmp_path: Path, rows: list[dict]) -> list[StoredAlert]:
    logs = tmp_path / "logs" / "windows.json"
    logs.parent.mkdir(parents=True, exist_ok=True)
    logs.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs.parent], workers=0)
    _, alerts = run_detections(store, packaged_rules_dir())
    return alerts


def _ids(alerts: list[StoredAlert]) -> set[str]:
    return {alert.analytic_id for alert in alerts}


def test_flat_sysmon_record_is_read_as_windows() -> None:
    when = DAY + timedelta(minutes=3)
    event = normalize(
        _flat(
            10,
            when,
            User="CORP\\alee",
            SourceImage="C:\\Tools\\a.exe",
            GrantedAccess="0x1FFFFF",
            TargetImage="C:\\Windows\\system32\\lsass.exe",
        ),
        Path("x.json"),
        1,
    )
    assert event is not None
    assert (event.log_product, event.log_service, event.event_category) == ("windows", "sysmon", "process")
    assert event.host_name == HOST
    assert event.event_time == when
    assert event.user_name == "alee"
    assert event.process_name == "C:\\Tools\\a.exe"
    assert event.target_resource == "C:\\Windows\\system32\\lsass.exe"
    assert event.event_action == "process access 0x1fffff"


def test_sysmon_sid_and_bad_mask_are_not_kept() -> None:
    event = normalize(
        _flat(
            10,
            DAY,
            User="S-1-5-21-1-2-3-1108",
            GrantedAccess="0x1FFFFF; drop table",
            SourceImage="C:\\a.exe",
            TargetImage="C:\\b.exe",
        ),
        Path("x.json"),
        1,
    )
    assert event is not None
    # The collector's SYSTEM account is never the actor, and a SID names no shared account.
    assert event.user_name is None
    assert not (event.event_action or "").startswith("process access")


def test_sysmon_registry_event_targets_the_key() -> None:
    key = "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
    event = normalize(_flat(13, DAY, TargetObject=key, Details="x"), Path("x.json"), 1)
    assert event is not None
    assert event.event_category == "configuration"
    assert event.target_resource == key


def test_lsass_read_is_flagged_but_windows_own_access_is_not(tmp_path: Path) -> None:
    lsass = "C:\\Windows\\system32\\lsass.exe"
    rows = [
        _flat(
            10,
            DAY,
            User="CORP\\alee",
            SourceImage="C:\\Users\\alee\\dump.exe",
            TargetImage=lsass,
            GrantedAccess="0x1410",
        ),
        _flat(
            10,
            DAY,
            User="NT AUTHORITY\\SYSTEM",
            SourceImage="C:\\Windows\\system32\\wininit.exe",
            TargetImage=lsass,
            GrantedAccess="0x1fffff",
        ),
        # A query-only handle cannot read memory.
        _flat(
            10,
            DAY,
            User="CORP\\alee",
            SourceImage="C:\\Windows\\system32\\svchost.exe",
            TargetImage=lsass,
            GrantedAccess="0x1000",
        ),
    ]
    hits = [a for a in _detect(tmp_path, rows) if a.analytic_id == "sigma:tw-lsass-access"]
    assert len(hits) == 1
    assert hits[0].evidence_count == 1


def test_script_run_key_flagged_but_vendor_run_key_is_not(tmp_path: Path) -> None:
    run = "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"
    rows = [
        _flat(
            13,
            DAY,
            Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            TargetObject=run + "WebCache",
            Message="Details: C:\\Windows\\System32\\rundll32.exe C:\\Users\\alee\\AppData\\Roaming\\c.dll,Start",
        ),
        _flat(
            13,
            DAY,
            Image="C:\\Program Files\\Teams\\Update.exe",
            TargetObject=run + "Teams",
            Message="Details: C:\\Program Files\\Teams\\Update.exe --processStart Teams.exe",
        ),
    ]
    hits = [a for a in _detect(tmp_path, rows) if a.analytic_id == "sigma:tw-run-key-script"]
    assert len(hits) == 1


def test_startup_file_from_script_flagged_but_installer_file_is_not(tmp_path: Path) -> None:
    folder = "C:\\Users\\alee\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\"
    rows = [
        _flat(
            11,
            DAY,
            Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            TargetFilename=folder + "hostui.lnk",
            User="CORP\\alee",
        ),
        _flat(
            11,
            DAY,
            Image="C:\\Windows\\System32\\msiexec.exe",
            TargetFilename=folder + "Vendor Tray.lnk",
            User="CORP\\alee",
        ),
    ]
    hits = [a for a in _detect(tmp_path, rows) if a.analytic_id == "sigma:tw-startup-folder"]
    assert len(hits) == 1


def test_wmi_subscription_flagged_but_builtin_binding_is_not(tmp_path: Path) -> None:
    rows = [
        _flat(
            20,
            DAY,
            Operation="Created",
            User="CORP\\alee",
            Message="WmiEventConsumer activity detected: Name: Updater Destination: powershell -nop",
        ),
        _flat(
            21,
            DAY,
            Operation="Created",
            User="NT AUTHORITY\\SYSTEM",
            Message='Consumer: NTEventLogEventConsumer.Name="SCM Event Log Consumer"',
        ),
    ]
    hits = [a for a in _detect(tmp_path, rows) if a.analytic_id == "sigma:tw-wmi-subscription"]
    assert len(hits) == 1


def test_service_install_by_person_flagged_but_machine_account_is_not(tmp_path: Path) -> None:
    rows = [
        _flat(
            4697,
            DAY,
            channel="Security",
            SubjectUserName="alee",
            SubjectDomainName="CORP",
            ServiceName="javamtsup",
            Message="A service was installed in the system. javamtsup",
        ),
        _flat(
            4697,
            DAY,
            channel="Security",
            SubjectUserName="WKS01$",
            SubjectDomainName="CORP",
            ServiceName="Spooler",
            Message="A service was installed in the system. Spooler",
        ),
        _flat(
            7045,
            DAY,
            channel="System",
            ServiceName="PSEXESVC",
            Message="A service was installed in the system. Service Name: PSEXESVC",
        ),
    ]
    found = _detect(tmp_path, rows)
    assert len([a for a in found if a.analytic_id == "sigma:tw-service-installed-by-user"]) == 1
    assert len([a for a in found if a.analytic_id == "sigma:tw-psexec-service"]) == 1


def test_attack_commands_flagged_and_their_look_alikes_are_not(tmp_path: Path) -> None:
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    net = "C:\\Windows\\System32\\net.exe"
    rows = [
        _start(DAY, ps, "powershell Invoke-Mimikatz -Command '\"kerberos::golden /user:x /ptt\"'"),
        _start(DAY, net, "net user toby Passw0rdX /add"),
        _start(DAY, net, "net user toby"),
        _start(DAY, net, "net use y: https://d.docs.live.net/abc /user:x"),
        _start(DAY, net, "net use z: \\\\files01\\share"),
        _start(DAY, "C:\\Users\\alee\\sdelete64.exe", "sdelete64.exe /accepteula C:\\x.rar"),
        _start(DAY, ps, "Remove-Item C:\\Temp\\old.log"),
        _flat(
            13,
            DAY,
            Image=ps,
            TargetObject="HKU\\S-1\\Software\\Classes\\Folder\\shell\\open\\command\\(Default)",
            Message="Details: powershell -nop",
        ),
        _start(DAY, "C:\\ProgramData\\v\\\u202ecod.3aka3.scr", "cod.3aka3.scr /S"),
    ]
    found = _ids(_detect(tmp_path, rows))
    assert {
        "sigma:tw-kerberos-ticket-forged",
        "sigma:tw-account-created",
        "sigma:tw-net-use-web-storage",
        "sigma:tw-secure-delete",
        "sigma:tw-uac-bypass-registry",
        "sigma:tw-rtlo-file-name",
    } <= found


def test_quiet_commands_raise_nothing_new(tmp_path: Path) -> None:
    net = "C:\\Windows\\System32\\net.exe"
    rows = [
        _start(DAY, net, "net user toby"),
        _start(DAY, net, "net use z: \\\\files01\\share"),
        _start(DAY, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "Get-Service"),
    ]
    found = _ids(_detect(tmp_path, rows))
    assert not found & {
        "sigma:tw-account-created",
        "sigma:tw-net-use-web-storage",
        "sigma:tw-rtlo-file-name",
        "TW-LATERAL-001",
    }


def test_nxlog_event_time_is_read_when_nothing_else_gives_one(tmp_path: Path) -> None:
    record = _flat(4624, DAY, channel="Security", TargetUserName="alee", LogonType=3, IpAddress="192.0.2.15")
    # NXLog's own output, with no collector hop: EventTime is the only time on the record.
    del record["@timestamp"]
    del record["host"]
    event = normalize(record, tmp_path / "nxlog.json", 1)
    assert event is not None
    assert event.event_time == DAY
    # With a collector's @timestamp beside it, the @timestamp is kept as before.
    stamped = _flat(4624, DAY, channel="Security", TargetUserName="alee", LogonType=3, IpAddress="192.0.2.15")
    later = normalize(stamped, tmp_path / "nxlog.json", 1)
    assert later is not None and later.event_time == DAY + timedelta(minutes=7)


def test_remote_command_parsing() -> None:
    targets, account, password = remote_command("PsExec64.exe \\\\FS02 -u CORP\\svc_backup -p Secret1 cmd /c whoami")
    assert targets == ["FS02"]
    assert account == "svc_backup"
    assert password
    targets, account, password = remote_command(
        "Invoke-Command -ComputerName DC01 -Credential $c -ScriptBlock { hostname }"
    )
    assert targets == ["DC01"]
    assert account is None
    assert not password
    # The local machine is not another machine.
    assert remote_command("Invoke-Command -ComputerName localhost { 1 }")[0] == []


def test_remote_command_with_password_is_flagged(tmp_path: Path) -> None:
    rows = [
        _start(DAY, "C:\\Tools\\PsExec64.exe", "PsExec64.exe \\\\FS02 -u CORP\\svc_backup -p Secret1 cmd"),
    ]
    hits = [a for a in _detect(tmp_path, rows) if a.analytic_id == "TW-LATERAL-001"]
    assert len(hits) == 1
    values = {(e.type, e.value) for e in hits[0].entities}
    assert ("host", HOST) in values
    assert ("user", "svc_backup") in values
    # The password never leaves the command line into the alert text.
    assert "Secret1" not in hits[0].description


def test_admin_remote_command_alone_is_not_flagged(tmp_path: Path) -> None:
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    rows = [_start(DAY, ps, "Invoke-Command -ComputerName FS02 -ScriptBlock { Get-Service }")]
    assert "TW-LATERAL-001" not in _ids(_detect(tmp_path, rows))


def test_remote_command_from_alerted_host_is_flagged(tmp_path: Path) -> None:
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    rows = [
        _start(DAY, ps, "powershell Invoke-Mimikatz -Command '\"kerberos::golden /user:x /ptt\"'"),
        _start(DAY + timedelta(hours=1), ps, "Invoke-Command -ComputerName FS02 -ScriptBlock { hostname }"),
    ]
    assert "TW-LATERAL-001" in _ids(_detect(tmp_path, rows))


def test_computer_account_domain_sign_ins_do_not_count_as_cadence(tmp_path: Path) -> None:
    rows = [
        _flat(
            4624,
            DAY + timedelta(seconds=index),
            channel="Security",
            TargetUserName="WKS01$",
            TargetDomainName="CORP",
            LogonType=3,
            IpAddress="10.0.0.5",
        )
        for index in range(120)
    ]
    assert "TW-CADENCE-001" not in _ids(_detect(tmp_path, rows))


POWERSHELL = "Microsoft-Windows-PowerShell/Operational"


def _script(text: str, when: datetime = DAY) -> dict:
    return _flat(4104, when, channel=POWERSHELL, ScriptBlockText=text, UserID="CORP\\alee")


POWERSHELL_CASES = [
    (
        "sigma:tw-powershell-screen-capture",
        "$g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)",
        "$bmp = New-Object Drawing.Bitmap 10, 10; $bmp.Save('C:\\Reports\\chart.png')",
    ),
    (
        "sigma:tw-powershell-keylogger",
        "$state = [Win32.User32]::GetAsyncKeyState($code); if ($state -eq -32767) { $log += $code }",
        "$key = [Console]::ReadKey($true)",
    ),
    (
        "sigma:tw-powershell-timestomp",
        "$file = Get-Item $path -Force; $file.CreationTime = $date; $file.LastWriteTime=$date",
        "Get-ChildItem C:\\Logs | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } | Remove-Item",
    ),
    (
        "sigma:tw-powershell-av-discovery",
        "Get-WmiObject -Namespace root\\SecurityCenter2 -Class AntiVirusProduct",
        "Get-WmiObject -Class Win32_OperatingSystem",
    ),
    (
        "sigma:tw-powershell-mail-collection",
        "$o = New-Object -ComObject Outlook.Application; $ns = $o.GetNameSpace('MAPI'); "
        "$ns.GetDefaultFolder(6).Items | Select Subject, Body",
        "$o = New-Object -ComObject Outlook.Application; $m = $o.CreateItem(0); $m.Subject = 'Weekly report'",
    ),
    (
        "sigma:tw-powershell-memory-injection",
        "$alloc = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr, $type); "
        "$mem = $VirtualAlloc.Invoke([IntPtr]::Zero, $size, 0x3000, 0x40)",
        "[Runtime.InteropServices.Marshal]::SizeOf([type][IntPtr])",
    ),
    (
        "sigma:tw-powershell-api-discovery",
        "Add-Type -TypeDefinition '[DllImport(\"netapi32.dll\")] public static extern int NetSessionEnum(...);'",
        "Add-Type -TypeDefinition '[DllImport(\"user32.dll\")] public static extern int MessageBox(...);'",
    ),
    (
        "sigma:tw-powershell-archive-staging",
        "Compress-Archive -LiteralPath $files -DestinationPath $env:APPDATA\\notes.zip -Force",
        "Compress-Archive -Path .\\build\\* -DestinationPath .\\dist\\release.zip",
    ),
]


def test_powershell_script_checks_and_their_look_alikes(tmp_path: Path) -> None:
    rows = []
    for offset, (_, attack, benign) in enumerate(POWERSHELL_CASES):
        # Two hours apart, so each check's hits stay in their own alert.
        rows.append(_script(attack, DAY + timedelta(hours=2 * offset)))
        rows.append(_script(benign, DAY + timedelta(hours=2 * offset + 1)))
    alerts = _detect(tmp_path, rows)
    for analytic, _, _ in POWERSHELL_CASES:
        hits = [alert for alert in alerts if alert.analytic_id == analytic]
        assert len(hits) == 1, analytic
        # Only the attack script is evidence; its look-alike stays quiet.
        assert hits[0].evidence_count == 1, analytic


def test_command_line_passwords_are_not_stored_and_still_flag(tmp_path: Path) -> None:
    # Invented values, split so no full password sits in the source.
    first, second = "Synth" + "Pw1x", "Synth" + "Pw2y"
    psexec = "C:\\Tools\\PsExec64.exe"
    net = "C:\\Windows\\System32\\net.exe"
    rows = [
        _start(DAY, psexec, f"PsExec64.exe \\\\FS02 -u CORP\\svc_backup -p {first} cmd"),
        _start(DAY, net, f"net user toby {second} /add"),
        _start(DAY, net, f"net use z: \\\\files01\\share {first} /user:CORP\\alee"),
    ]
    found = _ids(_detect(tmp_path, rows))
    assert {"TW-LATERAL-001", "sigma:tw-account-created"} <= found
    store = CaseStore(tmp_path / "case.duckdb")
    try:
        stored = store.execute("SELECT * FROM events").fetchall()
    finally:
        store.close()
    text = json.dumps([[str(value) for value in row] for row in stored])
    assert first not in text and second not in text
    assert "[REDACTED:password@" in text
    # The lateral check still sees that a password was written in the masked command.
    _, _, password = remote_command("PsExec64.exe \\\\FS02 -u CORP\\svc_backup -p [REDACTED:password@40-48] cmd")
    assert password
