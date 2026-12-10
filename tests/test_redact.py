from tracewright.redact import redact_text, redact_url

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
