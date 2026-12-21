# ADR 0007: Named operator tokens and a viewer role

Status: Accepted (owner decision, 2026-12-20)
Date: 2026-12-20

## Context

[ADR 0005](0005-security-model.md) gave a remote bind one access token that every operator shares. That suits one analyst. A team that shares a server cannot tell who marked an alert a false positive, cannot take access from one person without changing the token for everyone, cannot give anyone read-only access, and can be locked out together by one sender of wrong tokens (issue 21).

## Decision

- `serve --operators FILE` reads a YAML file that names each operator, with a role and the SHA-256 digest of that operator's own access token. `huntwright operator --name NAME --role ROLE` makes a token with `secrets.token_urlsafe(32)`, prints it once, and prints the entry for the file. Huntwright never stores the token.
- With an operators file, sign-in is asked for on every bind, loopback included. Without one, nothing changes: a remote bind has the single shared token, and loopback has no sign-in.
- There are two roles. An `analyst` can do everything. A `viewer` can read cases, alerts and chains, and is refused (403) when changing a status, adding a note or running a hunt query. The server enforces this; the page only hides what would be refused.
- The file is read again when its modification time or size changes. A session records the operator's name and is checked against the file on every request, so removing an entry ends that person's sessions and token at once, a changed role applies without signing in again, and nobody else is affected.
- If the file is missing or does not parse after a change, nobody can sign in until it is fixed, and a warning is printed once. The last good list is not kept, because that would keep a removed operator.
- Each status change and note stores its author. The author is the signed-in operator and is never taken from the request. `alert_triage` gains `updated_by`, `alert_notes` gains `author`, and a new table, `alert_triage_log`, keeps every status change with its time and author (the newest 500 for each alert). The UI, the API, `huntwright triage` and the JSON report show them. With the shared token or on loopback the author is empty; `huntwright triage --author NAME` records a name the caller gives.
- Wrong tokens are counted for each source address: ten in a minute pause sign-in for that address only. Two hundred in a minute across all addresses pause it for everyone, so many senders together are still bounded. At most 1,024 addresses are tracked apart; past that the rest share one count.

## Options

1. Named tokens in a file. Chosen. It needs nothing beyond the standard library and PyYAML, which is already a dependency, and it stores no passwords.
2. Sign-in through an identity provider (OIDC). The best fit for a large team, but it adds a dependency, a callback endpoint and provider setup to a tool that has none. Not selected.
3. Keep one token and read the operator's name from a header set by an authenticating proxy. It moves the whole problem to the proxy, and a mistake in the proxy's settings lets anyone claim any name. Not selected.

## Consequences

- A plain SHA-256 digest is enough only because the tokens are 256 random bits. The file must hold digests of tokens made by the `operator` command, not of passwords someone chose: a digest of a short password can be guessed offline by anyone who reads the file. The file format cannot tell the difference, so this is the administrator's responsibility, and the file should be readable only by the account that runs the server.
- Whoever can write the operators file controls who can sign in and with what role. It is trusted the way the case folder is.
- The author on a status or note is as trustworthy as the token: an operator who shares their token shares their name. An author given with `huntwright triage --author` is a claim by someone who can already write the case file.
- Behind a reverse proxy every request comes from the proxy's address, so the count for each address becomes one count for everyone, as before this change. Huntwright does not read forwarded-address headers, because they can be forged when there is no proxy.
- Sessions are still held in memory, at most 64 at a time, and end when the server stops.
- A viewer still sees everything in the case, including evidence. The role limits changes, not what can be read.
- Cases made before this change open as before. Their existing statuses and notes have no author and no history.

## Confirmation

`tests/test_operators.py` covers two operators signing in with different tokens, removing one while the other stays signed in, a changed role, a wrong token, a broken or missing file, a viewer refused on each write, the count for each address and for all, the author on status changes and notes, and a case file from before the change.
