# Security

## Reporting

Report vulnerabilities privately, either with GitHub's [private report form](https://github.com/will-bates11/huntwright/security/advisories/new) or by mail to william.bates11@outlook.com. Do not open a public issue for one. Please include the version, the command you ran, and the impact. Do not include live secrets from a case file in the report. A redacted marker or a description of the field is enough.

## Model

Huntwright is a local investigation tool. The person who can read the case file and the process can see the investigation.

- The UI binds to loopback, with no sign-in, unless `--allow-remote` is passed. A remote bind needs an access token: one that every operator shares, or with `--operators` one for each named operator, who is an analyst or a read-only viewer ([ADR 0007](docs/adr/0007-named-operators.md)). The operators file holds SHA-256 digests of random tokens made by `huntwright operator`; keep it readable only by the account that runs the server, and never put the digest of a chosen password in it. Tokens cross the network in the clear unless `--tls-cert` and `--tls-key` are given. It is not built to face the internet; keep it on a trusted network.
- Hunt accepts one `SELECT` or `WITH` statement. Every case database is opened with DuckDB's external access switched off, so a query cannot read or write another file, attach another database or load an extension, however it is written.
- Ingest refuses paths whose components are memory dumps, disk images, triage collections, or packet captures.
- Secret-shaped values (JWTs, bearer tokens, password assignments, cookies, SAS signatures, private key banners, cloud access keys) are replaced before they are written to DuckDB. Reports and API responses are redacted again.
- A short SHA-256 prefix of a redacted value is kept so the same secret can be correlated. The value itself is not stored.
- Logs from this process record file names, counts, and exception class names. They do not record record bodies.

## Case files

A case database is sensitive even after redaction: it contains account names, addresses, and actions. Treat `cases/` like evidence. Do not commit it.

## Dependencies

Runtime dependencies are DuckDB and PyYAML. JSON is parsed with the standard library: log records are untrusted input, and a native parser is one more place for a memory-safety bug. Reading `.evtx` files needs the optional `evtx` package, a native parser written in Rust; leave it uninstalled if you do not read `.evtx` files from untrusted machines. `bash scripts/check.sh` runs `pip-audit`. Do not disable that check to make a build pass.
