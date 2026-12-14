# ADR 0005: Redact before storage, loopback UI

Status: Accepted (owner decision, 2026-12-09)
Date: 2026-12-10

## Context

Exports contain passwords, tokens, cookies, and session material. An investigation tool can keep those values so an analyst can pivot, or it can drop them so a stolen case file is less useful to an attacker. The UI is a local viewer, not a multi-user service.

## Decision

- Replace secret-shaped substrings before insert. The marker records the type and the original span. A 16 character SHA-256 prefix is stored in `token_hash` when a secret was removed.
- Redact again when writing reports, hunt results, and API responses.
- Bind the UI to loopback unless the operator passes `--allow-remote`. There is no login.
- Hunt is a single read-only statement and cannot call file readers.
- Ingest refuses memory dumps, disk images, triage collections, and packet captures by directory name.
- Do not retain a reversible copy of the secret in the case file.

## Options

1. Redact before storage and keep a fingerprint. Chosen.
2. Store raw secrets in the case file and redact only on export. Better for pivoting on a token, worse if the case file leaks. Not selected.
3. Encrypt raw secrets with a local key. Keeps pivot capability if the key is separate from the case. More machinery, and the key-management story is not designed. Not selected.

## Consequences

An analyst cannot recover a token from Tracewright after ingest. Correlation of the same token, key, or cookie still works through the fingerprint. Passwords (`password=`, `passwd=`, `pwd=` values and passwords given as command arguments) get no fingerprint, because a short unsalted hash of a password a person chose can be guessed offline. Unusual secret formats can pass through. Pattern redaction can also mask a harmless string. Passwords given as command arguments (`psexec -p`, `net use ... PASSWORD`) are caught by a separate command-line pattern, applied to command lines, messages, and raw fields whose names mention a command or script, plus scheduled task XML (`TaskContent`), a WMI consumer's `Destination` and a PowerShell module log's `Payload`. A value in escaped quotes (`-Password \"...\"`) is masked whole. A password given together with a user name (curl's `-u user:PASSWORD`, Samba's `-U user%PASSWORD`, an Impacket target `domain/user:PASSWORD@host`, or a URL's `user:PASSWORD@` user info, in any text) is masked and the user name kept, since detections key on who signed in. A password passed another way, such as a positional argument to an unknown tool, is stored as logged. A `password =` assignment whose value is a PowerShell command that produces a credential (`ConvertTo-SecureString`, `Read-Host`, `Get-Credential` and a few others) keeps the command name, so detections still see it; the literal handed to that command is masked by the command-line patterns.

## Confirmation

The owner confirmed option 1 on 2026-12-09. Secrets are redacted before storage. The case file does not keep a reversible copy, and there is no opt-in retention mode. Options 2 and 3 were not selected. The default is covered by the redaction test that plants a password and a JWT and asserts they are absent from the stored case.
