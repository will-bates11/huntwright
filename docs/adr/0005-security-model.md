# ADR 0005: Redact before storage, loopback UI

Status: Accepted (owner decision, 2026-12-09)
Date: 2026-12-10

## Context

Exports contain passwords, tokens, cookies, and session material. An investigation tool can keep those values so an analyst can pivot, or it can drop them so a stolen case file is less useful to an attacker. The UI is a local viewer, not a multi-user service.

## Decision

- Replace secret-shaped substrings before insert. The marker records the type and the original span. A 16 character SHA-256 prefix is stored in `token_hash` when a secret was removed.
- Redact again when writing reports, hunt results, and API responses.
- Bind the UI to loopback unless the operator passes `--allow-remote`. On loopback there is no login. A remote bind needs sign-in with an access token (see Amendment).
- Hunt is a single read-only statement and cannot call file readers. This is enforced by DuckDB, not by the statement check: case databases are opened with `enable_external_access` off, after a file named as a table (`SELECT * FROM 'file.csv'`) and an `E'...'` string were found to get past the check.
- Ingest refuses memory dumps, disk images, triage collections, and packet captures by directory name.
- Do not retain a reversible copy of the secret in the case file.

## Options

1. Redact before storage and keep a fingerprint. Chosen.
2. Store raw secrets in the case file and redact only on export. Better for pivoting on a token, worse if the case file leaks. Not selected.
3. Encrypt raw secrets with a local key. Keeps pivot capability if the key is separate from the case. More machinery, and the key-management story is not designed. Not selected.

## Consequences

An analyst cannot recover a token from Huntwright after ingest. Correlation of the same token, key, or cookie still works through the fingerprint. Passwords (`password=`, `passwd=`, `pwd=` values and passwords given as command arguments) get no fingerprint, because a short unsalted hash of a password a person chose can be guessed offline. Unusual secret formats can pass through. Pattern redaction can also mask a harmless string. Passwords given as command arguments (`psexec -p`, `net use ... PASSWORD`) are caught by a separate command-line pattern, applied to command lines, messages, and raw fields whose names mention a command or script, plus scheduled task XML (`TaskContent`), a WMI consumer's `Destination` and a PowerShell module log's `Payload`. A value in escaped quotes (`-Password \"...\"`) is masked whole. A password given together with a user name (curl's `-u user:PASSWORD`, Samba's `-U user%PASSWORD`, an Impacket target `domain/user:PASSWORD@host`, or a URL's `user:PASSWORD@` user info, in any text) is masked and the user name kept, since detections key on who signed in. A password passed another way, such as a positional argument to an unknown tool, is stored as logged. A `password =` assignment whose value is a PowerShell command that produces a credential (`ConvertTo-SecureString`, `Read-Host`, `Get-Credential` and a few others) keeps the command name, so detections still see it; the literal handed to that command is masked by the command-line patterns.

## Confirmation

The owner confirmed option 1 on 2026-12-09. Secrets are redacted before storage. The case file does not keep a reversible copy, and there is no opt-in retention mode. Options 2 and 3 were not selected. The default is covered by the redaction test that plants a password and a JWT and asserts they are absent from the stored case.

## Amendment, 2026-12-16: sign-in for a remote bind

[ADR 0007](0007-named-operators.md) adds named operators with their own tokens, a viewer role and a count of wrong tokens for each address. What follows describes the single shared token, which is still the default.

The owner asked for sign-in on a remote bind. `serve --allow-remote` with a host outside loopback now requires an access token of at least 32 characters, read from `--token-file` or made with `secrets.token_urlsafe(32)` and printed once on the operator's terminal. Signing in at `/login` starts a random session kept in the server's memory for 12 hours and sent as an HttpOnly, SameSite=Strict cookie (Secure under TLS). Scripts may send the token as a bearer header. The token is compared as a SHA-256 digest with a constant-time comparison. Ten wrong tokens in a minute pause sign-in, which also means a flood of wrong tokens can lock operators out while it lasts. A sign-in form posted from another origin is refused, and writes still need the `X-Huntwright-Client` header. `--tls-cert` and `--tls-key` serve TLS 1.2 or later with the standard library; without them the server warns that the token crosses the network in the clear. There is one shared token and no per-user accounts, so the case file does not record who did what.
