# Tuning

`detect --tuning FILE` reads a tuning file for one environment. Which thresholds exist, and their defaults, are in [Detections](detections.md).

A tuning file is YAML. Every key is checked: an unknown key, a malformed entry, or an allow entry wider than the rules below stops `detect` with exit code 1 and leaves the case unchanged.

```yaml
version: 1
domains: [contoso.com]          # added to the domains found in the sign-in logs
identities:
  - user: alex@contoso.com
    also: [abarnes, CONTOSO\abarnes]
suppress:
  - analytic: HW-SPRAY-002
    ip: 10.20.0.0/16
    reason: Load balancer health checks with a bad password
    expires: 2027-06-30
  - analytic: sigma:hw-inbox-rule
    user: svc-archive*
    reason: Archiving service creates rules nightly
severity:
  HW-DEVICECODE-001: low
thresholds:
  HW-SPRAY-002: 10
correlations:
  sigma:hw-corr-logon-fanout:
    timespan: 1h
    condition: {gte: 12}
placeholders:
  dc_ip_addresses: [192.0.2.10, 192.0.2.11]
  Administrators: [adm-*]
```

- `suppress` entries need `analytic`, `reason`, and at least one of `user`, `ip`, or `host`. All given fields must match. `user` and `host` take `*` and `?` wildcards but not a pattern of wildcards alone. `ip` takes an address or a range no wider than /8 (IPv4) or /16 (IPv6). A `host` without a dot also matches a host's short name. `expires` is a date; after it, the entry allows nothing and is listed as expired.
- `severity` sets an analytic's severity to critical, high, medium, low, or info.
- `thresholds` sets the minimum count for HW-CADENCE-001, HW-SPRAY-001, HW-SPRAY-002, HW-SPRAY-003, HW-CRED-001, HW-GUESS-001, HW-LEGACY-001, HW-SPN-002, HW-STORAGE-001, and HW-VAULT-001, from 1 to 1,000,000. Other thresholds are fixed.
- `correlations` changes a Sigma correlation rule, named `sigma:` and its `id`: `timespan` (such as `10m`, `1h` or `2d`, at most 30 days), `condition` (one or more of `gt`, `gte`, `lt`, `lte`, `eq` and `neq` with a number), or both. A condition replaces the rule's whole condition, and the field a `value_count`, `value_sum`, `value_avg` or `value_percentile` rule reads stays the rule's own. `temporal_ordered` rules take a timespan only. An entry that names no correlation rule that loaded stops `detect` with exit code 1, so run once without the file to see rule errors.
- `placeholders` lists, for each placeholder name a rule writes as `%name%`, a value or a list of up to 512 values. A value of only wildcards is refused, because in a rule's filter it would hide every alert the rule raises. A Sigma rule that uses `expand` on a placeholder not listed here fails with a rule error that names it. See [Detections](detections.md).
- The file's name and SHA-256, the alerts each entry allowed (including entries that allowed none), the severity changes, the correlation changes, and the expired entries are stored in the case and shown in the JSON and Markdown reports. Running `detect` again without the file returns to the defaults.
