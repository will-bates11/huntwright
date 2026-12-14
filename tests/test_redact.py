from tracewright.redact import redact_arguments, redact_command_line, redact_text, redact_url

JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def test_redacts_jwt_with_position_and_hides_value() -> None:
    text = f"prefix {JWT} suffix"
    result = redact_text(text)
    assert JWT not in result.text
    assert "jwt@" in result.text
    assert result.fingerprints


def test_redacts_password_assignment_but_keeps_key() -> None:
    result = redact_text("login password=SuperSecretValue123 next")
    assert "SuperSecretValue123" not in result.text
    assert "password" in result.text
    assert "password@" in result.text
    # A password keeps no fingerprint; a client secret beside it keeps one.
    assert result.fingerprints == ()
    both = redact_text("password=SuperSecretValue123 client_secret=AnotherValue456")
    assert len(both.fingerprints) == 1


def test_redacts_cookie_and_sas() -> None:
    cookie = redact_text("Cookie: session=abcdefghijklmnop")
    assert "abcdefghijklmnop" not in cookie.text
    sas = redact_text("https://x.blob.core.windows.net/a?sig=abcdefghijklmnopqrstuvwxyz012345")
    assert "abcdefghijklmnopqrstuvwxyz012345" not in sas.text


def test_url_keeps_attack_syntax_and_drops_secret_param() -> None:
    raw = "/admin/login?user=ada&password=SuperSecretValue123&q=' or '1'='1"
    result = redact_url(raw)
    assert "SuperSecretValue123" not in result.text
    assert "or" in result.text
    assert "password=" in result.text
    assert result.fingerprints == ()
    assert redact_url("/cb?code=abcdef123456&state=x").fingerprints


# Command-line passwords below are invented and are split so no full value sits in source.
PW = "Synth" + "Value9x"


def _masked(command: str) -> str:

    text = redact_command_line(command).text
    assert PW not in text, text
    return text


def test_command_line_flag_passwords_are_masked() -> None:
    assert "[REDACTED:password@" in _masked(f"psexec \\\\host01 -u CORP\\alex -p {PW} cmd.exe")
    assert "-Password [REDACTED:password@" in _masked(f'Invoke-Thing -User alex -Password "{PW}"')
    assert _masked(f"sqlcmd -S db01 /P {PW}").startswith("sqlcmd -S db01 /P [REDACTED:")
    assert "--password=[REDACTED" in _masked(f"tool --password={PW} --verbose")
    assert "-p[REDACTED:password@" in _masked(f"mysql -u root -p{PW} -h db.example.com")
    _masked(f'$s = ConvertTo-SecureString "{PW}" -AsPlainText -Force')


def test_passwords_in_escaped_quotes_are_masked_whole() -> None:
    # A command line quoted inside another string escapes its quotes, as a PowerShell
    # module log's parameter binding does.
    nested = _masked(f'value="Invoke-Thing -Identity \\"corp\\\\alex\\" -Password \\"{PW}!\\" -Force"')
    assert "-Password [REDACTED:password@" in nested and nested.endswith(' -Force"')
    _masked(f"psexec \\\\host01 -u alex -p \\'{PW}\\' cmd")
    _masked(f'cmd="$s = ConvertTo-SecureString \\"{PW}\\" -AsPlainText"')
    # An escaped quoted path after -p is still a path.
    kept = 'cmd="mkdir -p \\"/tmp/build\\""'
    assert redact_command_line(kept).text == kept


def test_net_use_and_net_user_passwords_are_masked() -> None:
    kept = _masked(f"net use Z: \\\\fs01.example.com\\share {PW} /user:CORP\\alex")
    assert kept.startswith("net use Z: \\\\fs01.example.com\\share [REDACTED:password@")
    assert kept.endswith("/user:CORP\\alex")
    _masked(f"net use \\\\fs01\\c$ /user:CORP\\alex {PW}")
    _masked(f'"C:\\Windows\\system32\\net.exe" use y: https://d.example.com/dav /user:alex@example.com {PW}')
    added = _masked(f"cmd /c net user helper {PW} /add & whoami")
    assert "net user helper [REDACTED:password@" in added and added.endswith("/add & whoami")


def test_command_lines_without_passwords_are_unchanged() -> None:

    for command in (
        "mkdir -p /tmp/build",
        "ssh -p 2222 admin@host.example.com",
        "net use",
        "net user alex",
        "net use \\\\fs01\\c$ * /user:CORP\\alex",
        "runas /user:alex cmd.exe",
        "powershell.exe -NoProfile -File C:\\Scripts\\inventory.ps1",
    ):
        assert redact_command_line(command).text == command


def test_net_use_to_a_web_folder_keeps_the_address() -> None:

    for command in (
        "net use y: https://d.docs.live.net/abc /user:x",
        "net use z: \\\\files01\\share",
        "net use z: /delete",
    ):
        assert redact_command_line(command).text == command
    assert _masked(f"net use https://dav.example.com/files {PW} /user:alex").startswith(
        "net use https://dav.example.com/files [REDACTED:password@"
    )


def test_command_line_passwords_leave_no_fingerprint() -> None:

    # A fingerprint of a typed password could be guessed offline and would become the
    # event's token hash, so only secret-shaped tokens keep one.
    assert redact_command_line(f"psexec \\\\host01 -u alex -p {PW} cmd").fingerprints == ()
    jwt = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12
    red = redact_command_line(f"curl -H 'Authorization: x {jwt}' -p {PW} https://example.com")
    assert len(red.fingerprints) == 1 and PW not in red.text and jwt not in red.text


def test_assigning_a_credential_command_keeps_the_command_name() -> None:
    literal = "Synth" + "Value9x"
    red = redact_command_line(f'$password = ConvertTo-SecureString -String "{literal}" -AsPlainText -Force')
    # The command stays visible to detections; the literal it is given is masked.
    assert "ConvertTo-SecureString" in red.text
    assert literal not in red.text
    assert "Read-Host" in redact_text("pwd=Read-Host").text
    # A password that only looks like a command is still masked.
    for value in ("Get-Started", "Read-Hostile", "$" + literal):
        assert value not in redact_text(f"password={value}").text


def test_masking_again_leaves_the_first_marker() -> None:
    secret = "Synth" + "Value9x"
    once = redact_command_line(f"tool --password={secret}").text
    assert redact_command_line(once).text == once
    assert redact_text(f"password={once.split('=', 1)[1]}").text == f"password={once.split('=', 1)[1]}"


def test_user_and_password_arguments_mask_only_the_password() -> None:
    secret = "Synth" + "Value9x"
    cases = {
        f"curl -u svc:{secret} https://api.corp.example/x": "curl -u svc:",
        f"curl --user svc:{secret} https://api.corp.example/x": "curl --user svc:",
        f"curl --user=svc:{secret} https://api.corp.example/x": "curl --user=svc:",
        f"curl.exe -usvc:{secret} https://api.corp.example/x": "curl.exe -usvc:",
        f"/usr/bin/curl -s --proxy-user proxy:{secret} https://example.com": "--proxy-user proxy:",
        f"curl -U 'proxy:{secret}' https://example.com": "curl -U 'proxy:",
        f"smbclient //fs.corp.example/share -U 'corp/svc%{secret}'": "-U 'corp/svc%",
        f"rpcclient -U svc%{secret} 192.0.2.10": "rpcclient -U svc%",
        f"net rpc user -S 192.0.2.10 --user=svc%{secret}": "--user=svc%",
        f"impacket-psexec corp.example/svc:{secret}@192.0.2.10": "corp.example/svc:",
        f"secretsdump.py 'corp.example/svc:{secret}'@192.0.2.10": "'corp.example/svc:",
        f"wmiexec.py svc:{secret}@198.51.100.4 whoami": "wmiexec.py svc:",
        f"curl -u ':{secret}' https://api.corp.example/x": "curl -u ':",
    }
    for line, kept in cases.items():
        out = redact_command_line(line)
        assert secret not in out.text, line
        assert kept in out.text, line
        assert "[REDACTED:password@" in out.text, line
        assert out.fingerprints == (), line


def test_url_user_info_masks_only_the_password() -> None:
    secret = "Synth" + "Value9x"
    for line in (
        f"git clone https://svc:{secret}@git.corp.example/r.git",
        f"curl -x http://proxy:{secret}@192.0.2.5:3128 https://example.com",
        f"psql postgresql://svc:{secret}@db.corp.example:5432/app",
        f"mongosh mongodb+srv://svc:{secret}@db.corp.example/admin",
    ):
        out = redact_command_line(line)
        assert secret not in out.text, line
        # The scheme and user name stay; only the password between ":" and "@" goes.
        assert "://svc:[REDACTED:password@" in out.text or "://proxy:[REDACTED:password@" in out.text, line
    # Any text, not only command lines, and URL fields.
    assert secret not in redact_text(f"fetch failed for https://svc:{secret}@files.corp.example/a").text
    url = redact_url(f"https://svc:{secret}@files.corp.example/a?x=1")
    assert secret not in url.text
    assert "svc:" in url.text and "files.corp.example/a" in url.text


def test_user_and_group_and_host_forms_are_not_passwords() -> None:
    for line in (
        "chown -R www-data:www-data /var/www/html",
        "docker run -u 1000:1000 -p 8080:80 nginx",
        "docker run -p 127.0.0.1:8080:80/udp nginx",
        "docker pull nginx:1.25@sha256:" + "ab" * 32,
        "scp backup.tgz svc@192.0.2.9:/tmp/",
        "git clone git@git.corp.example:org/r.git",
        "rsync -a host.corp.example:/srv/ /backup/",
        "ssh -L 8080:localhost:80 svc@192.0.2.9",
        "curl http://192.0.2.5:8080/path",
        "curl -u svc https://api.corp.example/x",
        "curl --user svc: https://api.corp.example/x",
        "smbclient -L //192.0.2.10 -U svc",
        "smbclient -L //192.0.2.10 -U %USERNAME%",
        "echo mailto:help@corp.example",
        'Write-Host "$env:USERNAME@$env:USERDNSDOMAIN"',
        "copy C:\\Users\\a@b.txt D:\\x",
        "ping6 2001:db8::1",
        "date -s 12:30:00",
        "ls -lU /tmp",
    ):
        assert redact_command_line(line).text == line, line


def test_user_flags_belong_to_the_named_command_only() -> None:
    secret = "Synth" + "Value9x"
    line = f"curl -u svc:{secret} https://example.com && docker run -u app:app nginx"
    out = redact_command_line(line).text
    assert secret not in out
    assert "docker run -u app:app nginx" in out


def test_user_and_password_in_separate_arguments() -> None:
    secret = "Synth" + "Value9x"
    args, prints = redact_arguments(["curl", "-u", f"svc:{secret}", "https://api.corp.example/x"])
    assert args[:2] == ["curl", "-u"]
    assert args[2].startswith("svc:[REDACTED:password@") and secret not in args[2]
    assert args[3] == "https://api.corp.example/x"
    assert prints == ()


def test_redis_cli_passwords_are_masked() -> None:
    secret = "Synth" + "Value9x"
    cases = {
        f"redis-cli -h 192.0.2.5 -a {secret} ping": ("redis-cli -h 192.0.2.5 -a ", " ping"),
        f"redis-cli -a '{secret}' --no-auth-warning info": ("redis-cli -a '", "' --no-auth-warning info"),
        f"valkey-cli -a {secret}": ("valkey-cli -a ", ""),
        f"/usr/bin/redis-cli -h db AUTH {secret}": ("/usr/bin/redis-cli -h db AUTH ", ""),
        f"redis-cli auth app {secret}": ("redis-cli auth app ", ""),
        f"redis-cli -p 6380 HELLO 3 AUTH app {secret} SETNAME probe": (
            "redis-cli -p 6380 HELLO 3 AUTH app ",
            " SETNAME probe",
        ),
    }
    for command, (before, after) in cases.items():
        text = redact_command_line(command).text
        assert secret not in text, command
        assert text.startswith(before + "[REDACTED:password@") and text.endswith(after), text


def test_redis_cli_keys_and_other_tools_flags_are_kept() -> None:
    for command in (
        "redis-cli GET auth",
        "redis-cli -h db -n 2 SET auth token1",
        "redis-cli -h auth-cache.corp.example ping",
        "redis-cli -a",
        "ls -a /tmp",
        "tar -a -cf backup.tar.gz /srv",
    ):
        assert redact_command_line(command).text == command


def test_password_environment_variables_are_masked() -> None:
    secret = "Synth" + "Value9x"
    for command in (
        f"PGPASSWORD={secret} psql -h db.corp.example",
        f"export MYSQL_PWD={secret}; mysql -u app",
        f"env SSHPASS={secret} sshpass -e ssh admin@192.0.2.8",
        f"REDISCLI_AUTH={secret} redis-cli ping",
        f'$env:PGPASSWORD="{secret}"; psql',
    ):
        text = redact_command_line(command).text
        assert secret not in text, command
        assert "=[REDACTED:password@" in text or '="[REDACTED:password@' in text


def test_environment_variables_that_hold_no_password_are_kept() -> None:
    for command in (
        "PGPASSWORD=$DB_PW psql",
        "PATH=/usr/local/bin:$PATH make",
        "TOKEN_FILE=/run/secrets/app ./start.sh",
        "git log --author=pat",
        "PWD=/home/pat OLDPWD=/tmp ls",
        "BYPASS=1 make",
    ):
        assert redact_command_line(command).text == command


def test_redis_cli_password_in_separate_arguments() -> None:
    secret = "Synth" + "Value9x"
    args, _ = redact_arguments(["redis-cli", "-a", secret, "ping"])
    assert args[:2] == ["redis-cli", "-a"]
    assert args[2].startswith("[REDACTED:password@") and args[3] == "ping"
