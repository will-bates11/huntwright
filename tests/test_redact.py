from tracewright.redact import redact_command_line, redact_text, redact_url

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
