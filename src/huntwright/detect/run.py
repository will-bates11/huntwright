"""Run Sigma and native analytics and write alerts."""

from __future__ import annotations

import ipaddress
import json
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from huntwright.correlate import build_chains, chain_rows
from huntwright.detect.inventory_context import annotate_targets
from huntwright.detect.native import (
    admin_policy_sql,
    agent_blocked_sql,
    agent_on_server_sql,
    agent_paced_sql,
    agent_secret_upload_sql,
    alternating_address_sql,
    app_new_address_sql,
    assume_role_denied_sql,
    auth_spray_spread_sql,
    auth_spray_sql,
    ca_policy_weakened_sql,
    cadence_sql,
    certificate_issued_sql,
    chain_sql,
    credential_burst_sql,
    decode_encoded_command,
    device_code_sql,
    distributed_spray_sql,
    encoded_powershell_reasons,
    encoded_powershell_rows_sql,
    entities_for,
    federated_credential_sql,
    foothold_sql,
    foreign_access_key_sql,
    graph_enumeration_sql,
    graph_sql,
    has_encoded_command,
    inline_powershell_reasons,
    interesting_sequence,
    kerberoast_rc4_sql,
    kerberoast_sql,
    key_vault_sql,
    legacy_password_sql,
    lockout_spread_sql,
    mailbox_sweep_sql,
    make_alert_id,
    mfa_fatigue_sql,
    model_abuse_sql,
    okta_session_addresses_sql,
    owner_added_sql,
    password_guess_sql,
    remote_command,
    remote_command_rows_sql,
    root_console_without_mfa_sql,
    service_principal_burst_sql,
    service_principal_web_sql,
    slow_spray_sql,
    source_anchor_sql,
    started_by_management_agent,
    storage_read_sql,
    tireless_session_sql,
    token_reuse_sql,
    tool_user_agent_sql,
    unvouched_change_sql,
    user_agent_rotation_sql,
    vendor_sql,
    web_spray_sql,
)
from huntwright.detect.sigma import CompiledRule, RuleFailure, load_rules
from huntwright.detect.sigma_correlation import CorrelationError
from huntwright.detect.sigma_correlation import evaluate as evaluate_correlation
from huntwright.identity import IdentityResolver
from huntwright.ingest.capolicy import GRANT, SCOPE, STATE
from huntwright.ingest.inventory import annotate_alerts
from huntwright.models import Entity
from huntwright.redact import redact_text
from huntwright.store import CaseStore
from huntwright.tuning import Tuning, apply_tuning, resolver_for, tune_correlations

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class StoredAlert:
    alert_id: str
    analytic_id: str
    title: str
    severity: str
    event_time: datetime | None
    end_time: datetime | None
    description: str
    tactics: list[str]
    techniques: list[str]
    entities: list[Entity]
    evidence_count: int
    evidence_ids: list[str]
    source: str


# Alert groups kept per Sigma rule. A rule that reaches it is reported as truncated.
SIGMA_ROW_LIMIT = 20000
# Addresses listed on one distributed spray alert. The description gives the full count.
MAX_SPRAY_ADDRESSES = 50


@dataclass
class DetectReport:
    rules_loaded: int = 0
    rule_errors: list[dict[str, str]] = field(default_factory=list)
    # Rules that loaded but name fields Huntwright does not keep, so some of their checks
    # can never match.
    partial_rules: list[dict[str, object]] = field(default_factory=list)
    alerts: int = 0
    sigma_alerts: int = 0
    native_alerts: int = 0
    truncated_rules: list[str] = field(default_factory=list)
    suppressed: int = 0
    tuning: dict[str, object] | None = None


def run_detections(
    store: CaseStore,
    rules_dir: Path | Sequence[Path],
    tuning: Tuning | None = None,
    today: date | None = None,
) -> tuple[DetectReport, list[StoredAlert]]:
    tuning = tuning or Tuning()
    directories = [rules_dir] if isinstance(rules_dir, Path) else list(rules_dir)
    rules, failures = load_rule_dirs(directories, tuning.placeholders)
    # Before the case is touched, so a tuning entry that names no correlation changes nothing.
    tune_correlations(rules, tuning)
    store.rebuild_deduped()
    store.clear_findings()
    report = DetectReport()
    report.rules_loaded = len(rules)
    report.rule_errors = [{"path": item.path, "error": item.error} for item in failures]
    report.partial_rules = [
        {"path": rule.path, "unknown_fields": rule.unknown_fields} for rule in rules if rule.unknown_fields
    ]
    alerts: list[StoredAlert] = []
    for rule in rules:
        if not rule.standalone:
            # It feeds a correlation and raises no alerts of its own.
            continue
        try:
            hits = _correlation_hits(store, rule) if rule.correlation is not None else _sigma_hits(store, rule)
        except RuleFailureError as exc:
            report.rule_errors.append({"path": rule.path, "error": exc.error})
            continue
        if len(hits) >= SIGMA_ROW_LIMIT:
            # Results past the limit are dropped; say so rather than look complete.
            report.truncated_rules.append(rule.path)
        alerts.extend(hits)
    report.sigma_alerts = len(alerts)
    native = _native_hits(store, tuning)
    # Remote commands are judged against the alerts already found on their source host.
    native.extend(_remote_commands(store, alerts + native))
    # Remote sign-ins are judged against everything found so far, the remote commands included.
    native.extend(_remote_sign_ins(store, alerts + native))
    report.native_alerts = len(native)
    alerts.extend(native)
    alerts = _drop_covered_credential_bursts(alerts)
    resolver = resolver_for(tuning, _organization_domains(store))
    # Allowed activity is removed before recurring alerts fold, so it cannot hold a fold open.
    alerts, tuning_report = apply_tuning(alerts, tuning, resolver, today or datetime.now(UTC).date())
    report.suppressed = tuning_report.suppressed
    if tuning.sha256:
        report.tuning = tuning_report.as_dict()
    store.meta_set("tuning_report", json.dumps(report.tuning) if report.tuning else "")
    alerts = collapse_recurring(alerts)
    annotate_alerts(store, alerts)
    annotate_targets(store, alerts)
    _insert_alerts(store, alerts)
    chains = build_chains(alerts, link_key=_link_key(resolver))
    rows = chain_rows(chains)
    if rows:
        store.con.executemany(
            "INSERT INTO chains VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (chain_id) DO NOTHING",
            rows,
        )
    report.alerts = len(alerts)
    store.meta_set("detect_alerts", str(len(alerts)))
    store.meta_set("detect_chains", str(len(chains)))
    return report, alerts


# Analytics that report the same secret reads HW-CRED-001 counts, but name what was read.
_SPECIFIC_SECRET_READS = frozenset({"HW-VAULT-001", "sigma:hw-k8s-secret"})


def _drop_covered_credential_bursts(alerts: list[StoredAlert]) -> list[StoredAlert]:
    """Drop a HW-CRED-001 burst that a more specific secret-read alert already covers.

    The broad burst counts Key Vault and Kubernetes secret reads too, so the same reads
    otherwise raise two alerts: the specific one and the burst. A burst is covered when a
    specific alert shares a user or address with it, overlaps it in time, and is at least
    as severe. The burst is dropped whole even if it also counted other reads in that
    window, since the specific alert already puts that identity and time in front of an
    analyst. A burst at another time, or by another user and address, still stands.
    """
    specific = [a for a in alerts if a.analytic_id in _SPECIFIC_SECRET_READS and a.event_time]

    def identities(alert: StoredAlert) -> set[tuple[str, str]]:
        return {(e.type, e.value.lower()) for e in alert.entities if e.type in {"user", "ip"} and e.value}

    def covered(burst: StoredAlert) -> bool:
        if not burst.event_time:
            return False
        start, end = burst.event_time, burst.end_time or burst.event_time
        mine = identities(burst)
        for other in specific:
            other_start = other.event_time or start
            other_end = other.end_time or other_start
            if other_start > end or other_end < start:
                continue
            if _SEVERITY_ORDER.get(other.severity, 9) > _SEVERITY_ORDER.get(burst.severity, 9):
                continue
            if mine & identities(other):
                return True
        return False

    return [a for a in alerts if a.analytic_id != "HW-CRED-001" or not covered(a)]


_REMOTE_WINDOW = timedelta(hours=8)


@dataclass
class _RemoteGroup:
    first: datetime
    last: datetime
    by_address: bool
    ids: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    accounts: list[str] = field(default_factory=list)
    password: bool = False


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _remote_commands(store: CaseStore, found: list[StoredAlert]) -> list[StoredAlert]:
    """Commands that run on another machine, from a host that already has an alert or with a
    password written into the command.

    Administrators run remote commands every day, so one on its own is not reported. Coming
    from a host already under suspicion, it is the step from one machine to the next, and
    naming the target host lets the chain follow it there.
    """
    known: dict[str, str] = {}
    for (name,) in store.execute(
        "SELECT DISTINCT host_name FROM events_deduped WHERE log_product = 'windows' AND host_name IS NOT NULL"
    ).fetchall():
        full = str(name)
        known.setdefault(full.lower(), full)
        known.setdefault(full.lower().split(".")[0], full)
    alerted: dict[str, list[datetime]] = defaultdict(list)
    for alert in found:
        if alert.severity not in {"high", "critical"} or alert.event_time is None:
            continue
        for entity in alert.entities:
            if entity.type == "host":
                alerted[entity.value.lower()].append(alert.event_time)
    groups: dict[tuple[str, str], _RemoteGroup] = {}
    for event_id, when, host, user, command in store.execute(remote_command_rows_sql()).fetchall():
        moment = _as_dt(when)
        if moment is None:
            continue
        targets, account, password = remote_command(str(command))
        for target in targets:
            # A target whose own logs are not in the case is still another machine, and
            # often the one an intruder picked because nobody watches it.
            resolved = known.get(target.lower()) or known.get(target.lower().split(".")[0])
            name = resolved or target
            if name.lower() == str(host).lower():
                continue
            group = groups.setdefault((str(host), name), _RemoteGroup(moment, moment, _is_address(name)))
            group.first = min(group.first, moment)
            group.last = max(group.last, moment)
            group.ids.append(str(event_id))
            if user and user not in group.users:
                group.users.append(str(user))
            if account and account not in group.accounts:
                group.accounts.append(account)
            group.password = group.password or password
    alerts: list[StoredAlert] = []
    for (host, target), group in groups.items():
        near = any(
            group.first - _REMOTE_WINDOW <= seen <= group.last + _REMOTE_WINDOW
            for seen in alerted.get(host.lower(), [])
        )
        if not (group.password or near):
            continue
        entities = entities_for(user=group.users[0] if group.users else None, host=host)
        entities.append(Entity("ip" if group.by_address else "host", target))
        runners = {user.lower() for user in group.users}
        for account in group.accounts[:3]:
            if account.lower() not in runners:
                entities.append(Entity("user", account))
        reasons = []
        if group.password:
            reasons.append("with a password written in the command")
        if near:
            reasons.append("from a host that already has alerts")
        alerts.append(
            _alert(
                analytic_id="HW-LATERAL-001",
                title="Command run on another machine",
                severity="high",
                start=group.first,
                end=group.last,
                description=f"{host} ran a command on {target} " + " and ".join(reasons) + ".",
                tactics=["lateral-movement"],
                techniques=["T1021"],
                entities=entities,
                evidence_count=len(group.ids),
                evidence_ids=group.ids,
                source="native",
                entity_key=f"{host}>{target}",
            )
        )
    return alerts


_REMOTE_INSTALL_WINDOW = timedelta(minutes=2)
# Accounts a remote sign-in by itself says nothing about: the machine's own account and the
# null session Windows uses for anonymous share listing.
_QUIET_LOGON_USERS = {"anonymous logon", "system", "local service", "network service"}


def _remote_sign_in_rows_sql() -> str:
    """Remote desktop sign-ins (logon type 10), and network sign-ins (type 3) that are
    followed within two minutes by a new service on the same machine, the way PsExec and
    similar tools start their payload."""
    window = int(_REMOTE_INSTALL_WINDOW.total_seconds())
    return f"""
        WITH logons AS (
            SELECT
                event_id,
                event_time,
                host_name,
                user_name,
                source_ip,
                json_extract_string(extra, '$.LogonType') AS logon_type,
                json_extract_string(extra, '$.WorkstationName') AS workstation
            FROM events_deduped
            WHERE log_product = 'windows'
              AND event_code = '4624'
              AND event_time IS NOT NULL
              AND host_name IS NOT NULL
              AND json_extract_string(extra, '$.LogonType') IN ('3', '10')
        ),
        installs AS (
            SELECT
                event_id,
                event_time,
                lower(host_name) AS host,
                coalesce(service_name, json_extract_string(extra, '$.ServiceName')) AS service
            FROM events_deduped
            WHERE log_product = 'windows'
              AND event_code IN ('7045', '4697')
              AND event_time IS NOT NULL
              AND host_name IS NOT NULL
        )
        SELECT
            l.event_id,
            l.event_time,
            l.host_name,
            l.user_name,
            l.source_ip,
            l.workstation,
            l.logon_type,
            i.event_id AS install_id,
            i.service
        FROM logons AS l
        LEFT JOIN installs AS i
          ON l.logon_type = '3'
         AND lower(l.host_name) = i.host
         AND i.event_time BETWEEN l.event_time AND l.event_time + INTERVAL {window} SECOND
        WHERE l.logon_type = '10' OR i.event_id IS NOT NULL
        ORDER BY l.event_time, l.event_id, i.event_time, i.event_id
        LIMIT {SIGMA_ROW_LIMIT}
    """


@dataclass
class _SignInGroup:
    first: datetime
    last: datetime
    ids: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    source_hosts: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def _short_host(name: str) -> str:
    return name.strip().lower().split(".")[0]


def _usable_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return not (address.is_loopback or address.is_unspecified)


def _remote_sign_ins(store: CaseStore, found: list[StoredAlert]) -> list[StoredAlert]:
    """Remote desktop sign-ins and remote service starts, from a source that already has an
    alert.

    Both are how an intruder moves on once a machine is theirs, and both are routine for
    administrators, so the sign-in is reported only when the address it came from, or the
    machine behind that address, has a high or critical alert within eight hours. The
    alert names the machine signed in to, so the chain can follow the intruder there.
    """
    alerted_hosts: dict[str, list[datetime]] = defaultdict(list)
    alerted_addresses: dict[str, list[datetime]] = defaultdict(list)
    for alert in found:
        if alert.severity not in {"high", "critical"} or alert.event_time is None:
            continue
        for entity in alert.entities:
            if entity.type == "host":
                alerted_hosts[_short_host(entity.value)].append(alert.event_time)
            elif entity.type == "ip":
                alerted_addresses[entity.value.strip().lower()].append(alert.event_time)
    if not alerted_hosts and not alerted_addresses:
        return []
    # Sysmon network connections a machine started itself show which address it had.
    address_hosts: dict[str, set[str]] = defaultdict(set)
    for address, host in store.execute(
        """
        SELECT DISTINCT source_ip, host_name FROM events_deduped
        WHERE log_product = 'windows' AND event_code = '3'
          AND source_ip IS NOT NULL AND host_name IS NOT NULL
          AND lower(coalesce(json_extract_string(extra, '$.Initiated'), '')) = 'true'
        LIMIT 100000
        """
    ).fetchall():
        address_hosts[str(address).strip().lower()].add(str(host))

    def near(times: list[datetime], moment: datetime) -> bool:
        return any(moment - _REMOTE_WINDOW <= seen <= moment + _REMOTE_WINDOW for seen in times)

    groups: dict[tuple[str, str, str], _SignInGroup] = {}
    for row in store.execute(_remote_sign_in_rows_sql()).fetchall():
        event_id, when, host, user, address, workstation, logon_type, install_id, service = row
        moment = _as_dt(when)
        if moment is None:
            continue
        account = str(user or "").strip()
        if not account or account.endswith("$") or account.lower() in _QUIET_LOGON_USERS:
            continue
        target = str(host)
        address_text = str(address or "").strip()
        sources: list[str] = []
        if workstation and str(workstation).strip() not in {"", "-"}:
            sources.append(str(workstation).strip())
        if _usable_address(address_text):
            sources.extend(sorted(address_hosts.get(address_text.lower(), set())))
        sources = [name for name in sources if _short_host(name) != _short_host(target)]
        reasons: list[str] = []
        if _usable_address(address_text) and near(alerted_addresses.get(address_text.lower(), []), moment):
            reasons.append(f"{address_text} has alerts")
        for name in sources:
            if near(alerted_hosts.get(_short_host(name), []), moment):
                reasons.append(f"{name} has alerts")
                break
        if not reasons:
            continue
        source = address_text if _usable_address(address_text) else sources[0]
        kind = "rdp" if logon_type == "10" else "service"
        group = groups.setdefault((source, target, kind), _SignInGroup(moment, moment))
        group.first = min(group.first, moment)
        group.last = max(group.last, moment)
        for value in (event_id, install_id):
            if value is not None and str(value) not in group.ids:
                group.ids.append(str(value))
        if account not in group.users:
            group.users.append(account)
        if service and str(service)[:80] not in group.services:
            group.services.append(str(service)[:80])
        for name in sources:
            if name not in group.source_hosts:
                group.source_hosts.append(name)
        for reason in reasons:
            if reason not in group.reasons:
                group.reasons.append(reason)
    alerts: list[StoredAlert] = []
    for (source, target, kind), group in groups.items():
        entities = entities_for(user=group.users[0], host=target)
        if _usable_address(source):
            entities.append(Entity("ip", source))
        for name in group.source_hosts[:2]:
            entities.append(Entity("host", name))
        users = ", ".join(group.users[:3])
        if kind == "rdp":
            title = "Remote desktop sign-in from a suspect source"
            what = f"{users} signed in to {target} by remote desktop from {source}"
            techniques = ["T1021.001"]
        else:
            title = "Remote service started from a suspect source"
            services = ", ".join(group.services[:3])
            what = (
                f"{users} signed in to {target} over the network from {source} and the service {services} was created"
            )
            techniques = ["T1021.002", "T1569.002"]
        alerts.append(
            _alert(
                analytic_id="HW-LATERAL-002",
                title=title,
                severity="high",
                start=group.first,
                end=group.last,
                description=f"{what}; " + " and ".join(group.reasons[:3]) + ".",
                tactics=["lateral-movement"],
                techniques=techniques,
                entities=entities,
                evidence_count=len(group.ids),
                evidence_ids=group.ids,
                source="native",
                entity_key=f"{source}>{target}:{kind}",
            )
        )
    return alerts


def _matched_ids(event_ids: object) -> list[str]:
    """The first events a Sigma rule matched in a group, earliest first. Evidence lines and
    inventory notes read these, so a group of several matches shows more than its first."""
    if not isinstance(event_ids, list):
        return []
    return [str(item) for item in event_ids if item]


def _sigma_hits(store: CaseStore, rule: CompiledRule) -> list[StoredAlert]:
    if rule.timeframe is not None:
        return _sigma_count_hits(store, rule)
    sql = f"""
        -- Records of one Linux audit event share a time to the millisecond, so a tie on
        -- time is broken by where the record sits in its file, which keeps the evidence
        -- the same from run to run.
        WITH hits AS (
            SELECT
                event_id,
                event_time,
                src_file,
                src_line,
                coalesce(user_name, '') AS user_name,
                coalesce(source_ip, '') AS source_ip,
                coalesce(host_name, '') AS host_name,
                target_user_name,
                target_resource
            FROM events_deduped
            WHERE {rule.where_sql}
        ),
        lagged AS (
            SELECT *,
                lag(event_time) OVER (
                    PARTITION BY user_name, source_ip, host_name ORDER BY event_time
                ) AS prev_time
            FROM hits
        ),
        marked AS (
            SELECT *,
                CASE
                    WHEN prev_time IS NULL OR date_diff('minute', prev_time, event_time) > 15 THEN 1
                    ELSE 0
                END AS new_grp
            FROM lagged
        ),
        sess AS (
            SELECT *,
                sum(new_grp) OVER (
                    PARTITION BY user_name, source_ip, host_name ORDER BY event_time
                ) AS grp
            FROM marked
        )
        SELECT
            user_name,
            source_ip,
            host_name,
            min(event_time) AS t0,
            max(event_time) AS t1,
            count(*) AS n,
            any_value(target_user_name) AS target_user,
            any_value(target_resource) AS target_resource,
            arg_min(event_id, (event_time, src_file, src_line, event_id), 8) AS event_ids
        FROM sess
        GROUP BY user_name, source_ip, host_name, grp
        ORDER BY t0
        LIMIT {SIGMA_ROW_LIMIT}
    """
    try:
        rows = store.execute(sql, rule.params).fetchall()
    except Exception as exc:
        # A bad rule should not abort the rest of the run.
        raise RuleFailureError(rule.title, type(exc).__name__) from exc
    found: list[StoredAlert] = []
    for user_name, source_ip, host, t0, t1, count, target_user, target_resource, event_ids in rows:
        start = _as_dt(t0)
        entity_key = "|".join(
            [
                user_name or "",
                source_ip or "",
                host or "",
                start.strftime("%Y-%m-%dT%H:%M:%S.%f") if start else "",
            ]
        )
        description = rule.description or rule.title
        found.append(
            _alert(
                analytic_id=f"sigma:{rule.rule_id}",
                title=rule.title,
                severity=rule.level,
                start=start,
                end=_as_dt(t1),
                description=description,
                tactics=rule.tactics,
                techniques=rule.techniques,
                entities=_with_target(
                    entities_for(
                        user=user_name or None,
                        ip=source_ip or None,
                        host=host,
                        resource=target_resource or target_user,
                    ),
                    target_user,
                ),
                evidence_count=int(count),
                evidence_ids=_matched_ids(event_ids),
                source="sigma",
                entity_key=str(entity_key),
            )
        )
    return found


def _sigma_count_hits(store: CaseStore, rule: CompiledRule) -> list[StoredAlert]:
    op = rule.count_op
    if op not in {">", ">=", "<", "<="} or rule.count_value is None or rule.timeframe is None:
        raise RuleFailureError(rule.title, "bad count")
    sql = f"""
        SELECT
            coalesce(user_name, '') AS user_name,
            coalesce(source_ip, '') AS source_ip,
            coalesce(host_name, '') AS host_name,
            min(event_time) AS t0,
            max(event_time) AS t1,
            count(*) AS n,
            any_value(target_user_name) AS target_user,
            any_value(target_resource) AS target_resource,
            arg_min(event_id, (event_time, src_file, src_line, event_id), 8) AS event_ids
        FROM events_deduped
        WHERE {rule.where_sql}
          AND event_time IS NOT NULL
        GROUP BY 1, 2, 3, time_bucket(?::INTERVAL, event_time)
        HAVING count(*) {op} ?
        ORDER BY t0
        LIMIT {SIGMA_ROW_LIMIT}
    """
    try:
        rows = store.execute(sql, [*rule.params, rule.timeframe, rule.count_value]).fetchall()
    except Exception as exc:
        raise RuleFailureError(rule.title, type(exc).__name__) from exc
    found: list[StoredAlert] = []
    for user_name, source_ip, host, t0, t1, count, target_user, target_resource, event_ids in rows:
        start = _as_dt(t0)
        entity_key = "|".join(
            [
                user_name or "",
                source_ip or "",
                host or "",
                start.strftime("%Y-%m-%dT%H:%M:%S.%f") if start else "",
            ]
        )
        found.append(
            _alert(
                analytic_id=f"sigma:{rule.rule_id}",
                title=rule.title,
                severity=rule.level,
                start=start,
                end=_as_dt(t1),
                description=rule.description or rule.title,
                tactics=rule.tactics,
                techniques=rule.techniques,
                entities=_with_target(
                    entities_for(
                        user=user_name or None,
                        ip=source_ip or None,
                        host=host,
                        resource=target_resource or target_user,
                    ),
                    target_user,
                ),
                evidence_count=int(count),
                evidence_ids=_matched_ids(event_ids),
                source="sigma",
                entity_key=entity_key,
            )
        )
    return found


# Which entity a correlation's group-by value names, by the column it was read from.
_GROUP_ENTITY = {
    "user_name": "user",
    "target_user_name": "user",
    "source_ip": "ip",
    "destination_ip": "ip",
    "host_name": "host",
}
# Account fields Huntwright keeps in extra rather than a column.
_GROUP_USER_FIELDS = {"TargetUserName", "SubjectUserName", "User", "UserName", "SamAccountName"}
_CORRELATION_WORDS = {
    "event_count": "matching events",
    "value_count": "distinct values",
    "value_sum": "total",
    "value_avg": "average",
    "value_min": "minimum",
    "value_max": "maximum",
    "value_percentile": "percent of events had this value",
    "temporal": "of the rules matched",
    "temporal_ordered": "rules matched in order",
}


def _correlation_hits(store: CaseStore, rule: CompiledRule) -> list[StoredAlert]:
    correlation = rule.correlation
    if correlation is None:
        raise RuleFailureError(rule.title, "not a correlation rule")
    try:
        firings = evaluate_correlation(store, rule)
    except CorrelationError as exc:
        raise RuleFailureError(rule.title, str(exc)[:300]) from exc
    found: list[StoredAlert] = []
    for firing in firings:
        entities: list[Entity] = []
        named: list[str] = []
        for name, column, value in zip(correlation.group_by, correlation.group_columns, firing.group, strict=True):
            named.append(f"{name} {value[:120]}")
            kind = _GROUP_ENTITY.get(column or "") or ("user" if name in _GROUP_USER_FIELDS else None)
            if kind:
                entities.append(Entity(kind, value[:200]))
        if firing.ids:
            # The first event behind the finding names who and where, beside what it grouped by.
            row = store.execute(
                "SELECT user_name, source_ip, host_name FROM events_deduped WHERE event_id = ?", [firing.ids[0]]
            ).fetchone()
            if row:
                entities.extend(entities_for(user=row[0], ip=row[1], host=row[2]))
        entities = _unique_entities(entities)
        amount = f"{firing.metric:g} {_CORRELATION_WORDS.get(correlation.kind, '')}".strip()
        where = f" for {', '.join(named)}" if named else ""
        found.append(
            _alert(
                analytic_id=f"sigma:{rule.rule_id}",
                title=rule.title,
                severity=rule.level,
                start=firing.start,
                end=firing.end,
                description=f"{rule.description or rule.title} Correlation: {amount}{where}.",
                tactics=rule.tactics,
                techniques=rule.techniques,
                entities=entities,
                evidence_count=firing.last_seq - firing.first_seq + 1,
                evidence_ids=firing.ids,
                source="sigma",
                entity_key="|".join([*firing.group, firing.start.isoformat()]),
            )
        )
    return found


def _unique_entities(entities: list[Entity]) -> list[Entity]:
    seen: set[tuple[str, str]] = set()
    kept = []
    for entity in entities:
        key = (entity.type, entity.value.lower())
        if key not in seen:
            seen.add(key)
            kept.append(entity)
    return kept


class RuleFailureError(Exception):
    def __init__(self, title: str, error: str) -> None:
        super().__init__(f"{title}: {error}")
        self.title = title
        self.error = error


def _native_hits(store: CaseStore, tuning: Tuning) -> list[StoredAlert]:
    alerts: list[StoredAlert] = []
    alerts.extend(
        _simple_count(
            store,
            cadence_sql(tuning.threshold("HW-CADENCE-001")),
            analytic="HW-CADENCE-001",
            title="Machine-speed request cadence",
            severity="high",
            tactics=["reconnaissance"],
            techniques=["T1595"],
            description=(
                "One source address produced a burst of web, identity, or cloud events "
                "with sub-second spacing. Human operators do not sustain that cadence."
            ),
        )
    )
    alerts.extend(
        _simple_count(
            store,
            web_spray_sql(tuning.threshold("HW-SPRAY-001")),
            analytic="HW-SPRAY-001",
            title="High-volume authentication attempts against a web login",
            severity="high",
            tactics=["credential-access"],
            techniques=["T1110"],
            description="Many login requests from one address in a short window.",
        )
    )
    for row in store.execute(auth_spray_sql(tuning.threshold("HW-SPRAY-002"))).fetchall():
        entity, count, users, t0, t1 = row
        # The same burst against a single account is brute force rather than a spray.
        single = int(users) == 1
        alerts.append(
            _alert(
                analytic_id="HW-SPRAY-002",
                title="Brute force against one account" if single else "Password spray against many accounts",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"{int(count)} failed sign-ins for one account from one address."
                    if single
                    else f"{int(count)} failed sign-ins for {int(users)} accounts from one address."
                ),
                tactics=["credential-access"],
                techniques=["T1110.001"] if single else ["T1110.003"],
                entities=entities_for(ip=str(entity)),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    floor = tuning.threshold("HW-GUESS-001")
    for entity, failed_only, most, count, t0, t1, guessed, signed_in in store.execute(
        password_guess_sql(floor)
    ).fetchall():
        # Many accounts tried and one opened is a spray or stuffing run that worked. One
        # account failing and then signing in is also what a person does after a password
        # change, so it is reported one level lower.
        many = int(failed_only) >= floor
        account = str(signed_in if many else guessed)
        alerts.append(
            _alert(
                analytic_id="HW-GUESS-001",
                title="Password guessing followed by a successful sign-in",
                severity="high" if many else "medium",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"Sign-ins failed for {int(failed_only)} accounts from one address, which then signed in as "
                    f"{account}."
                    if many
                    else f"{int(most)} failed sign-ins for {account} from one address in 10 minutes, then a "
                    "successful one."
                ),
                tactics=["credential-access", "initial-access"],
                techniques=["T1110.003" if many else "T1110.001", "T1078"],
                entities=entities_for(user=account, ip=str(entity)),
                evidence_count=int(count or 0),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for entity, accounts, count, t0, t1, names in store.execute(
        legacy_password_sql(tuning.threshold("HW-LEGACY-001"))
    ).fetchall():
        listed = ", ".join(str(name) for name in names)
        more = int(accounts) - len(names)
        alerts.append(
            _alert(
                analytic_id="HW-LEGACY-001",
                title="Passwords proved valid through a legacy sign-in client",
                severity="medium",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"A legacy client at one address tried {int(accounts)} accounts and each was stopped only "
                    "after the password was accepted, by an MFA requirement or Conditional Access. Whoever "
                    f"sent them holds those passwords: {listed}{f' and {more} more' if more > 0 else ''}."
                ),
                tactics=["credential-access", "initial-access"],
                techniques=["T1110.003", "T1078"],
                entities=entities_for(user=str(names[0]), ip=str(entity)),
                evidence_count=int(count or 0),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for row in store.execute(auth_spray_spread_sql(tuning.threshold("HW-SPRAY-003"))).fetchall():
        entity, count, users, t0, t1 = row
        alerts.append(
            _alert(
                analytic_id="HW-SPRAY-003",
                title="Failed sign-ins from one address across accounts",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"{int(count)} failed sign-ins for {int(users)} accounts from one address over several hours."
                ),
                tactics=["credential-access"],
                techniques=["T1110.003"],
                entities=entities_for(ip=str(entity)),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for row in store.execute(key_vault_sql(tuning.threshold("HW-VAULT-001"))).fetchall():
        entity, count, t0, t1 = row
        alerts.append(
            _alert(
                analytic_id="HW-VAULT-001",
                title="Key Vault secret read",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=f"{int(count)} Key Vault secret reads from one address.",
                tactics=["credential-access"],
                techniques=["T1555"],
                entities=entities_for(ip=str(entity)),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for row in store.execute(storage_read_sql(tuning.threshold("HW-STORAGE-001"))).fetchall():
        entity, count, t0, t1 = row
        alerts.append(
            _alert(
                analytic_id="HW-STORAGE-001",
                title="Storage listing and blob reads",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=f"{int(count)} storage list or blob read operations from one address.",
                tactics=["discovery", "collection"],
                techniques=["T1530"],
                entities=entities_for(ip=str(entity)),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for row in store.execute(service_principal_web_sql()).fetchall():
        source_ip, user_name, t0, t1, count, event_id = row
        alerts.append(
            _alert(
                analytic_id="HW-SPN-001",
                title="Service principal sign-in from a web address",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description="Service principal sign-in from an address seen on the web edge within six hours.",
                tactics=["initial-access", "credential-access"],
                techniques=["T1078.004"],
                entities=entities_for(user=user_name, ip=source_ip),
                evidence_count=int(count),
                evidence_ids=[event_id] if event_id else [],
                source="native",
                entity_key=str(source_ip),
            )
        )
    for row in store.execute(certificate_issued_sql()).fetchall():
        event_id, when, user_name, target_user, host, source_ip = row
        alerts.append(
            _alert(
                analytic_id="HW-ADCS-001",
                title="Certificate issued for another account",
                severity="high",
                start=_as_dt(when),
                end=_as_dt(when),
                description="A certificate was issued to an account other than the account that requested it.",
                tactics=["credential-access"],
                techniques=["T1649"],
                entities=entities_for(user=user_name, host=host, ip=source_ip, resource=target_user),
                evidence_count=1,
                evidence_ids=[event_id] if event_id else [],
                source="native",
                entity_key="|".join([str(user_name or ""), str(target_user or "")]),
            )
        )
    for row in store.execute(ca_policy_weakened_sql()).fetchall():
        event_id, when, user_name, source_ip, policy, weakened, kinds = row
        # Exclusions alone are routine (break-glass accounts, a pilot group), so they are
        # medium; switching a policy off, dropping a control or narrowing its scope is high.
        severe = {STATE, GRANT, SCOPE} & set(str(kinds).split(","))
        name = f'Conditional Access policy "{policy}"' if policy else "A Conditional Access policy"
        alerts.append(
            _alert(
                analytic_id="HW-CA-001",
                title="Conditional Access policy weakened",
                severity="high" if severe else "medium",
                start=_as_dt(when),
                end=_as_dt(when),
                description=f"{name} was weakened while enabled: {weakened}.",
                tactics=["defense-evasion", "persistence"],
                techniques=["T1556.009"],
                entities=entities_for(user=user_name, ip=source_ip, resource=policy),
                evidence_count=1,
                evidence_ids=[event_id] if event_id else [],
                source="native",
                entity_key=str(event_id),
            )
        )
    for row in store.execute(credential_burst_sql(tuning.threshold("HW-CRED-001"))).fetchall():
        entity, count, t0, t1, source_ip, user_name = row
        alerts.append(
            _alert(
                analytic_id="HW-CRED-001",
                title="Rapid credential discovery",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description="Many secret, credential, or password reads by one principal in a short window.",
                tactics=["credential-access"],
                techniques=["T1552"],
                entities=entities_for(user=user_name, ip=source_ip),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for row in store.execute(token_reuse_sql()).fetchall():
        token_hash, ips, t0, t1, user_name = row
        alerts.append(
            _alert(
                analytic_id="HW-CRED-002",
                title="Token reused from more than one address",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description="The same secret fingerprint was seen from multiple source addresses.",
                tactics=["credential-access"],
                techniques=["T1550"],
                entities=entities_for(user=user_name, token=str(token_hash)),
                evidence_count=int(ips),
                evidence_ids=[],
                source="native",
                entity_key=str(token_hash),
            )
        )
    for row in store.execute(graph_sql()).fetchall():
        entity, count, t0, t1, user_name, source_ip, url_path, event_id = row
        alerts.append(
            _alert(
                analytic_id="HW-GRAPH-001",
                title="Suspicious Microsoft Graph privileged call",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description="Graph was used to change roles, grants, or application credentials.",
                tactics=["privilege-escalation", "persistence"],
                techniques=["T1098.003"],
                entities=entities_for(user=user_name, ip=source_ip, resource=url_path),
                evidence_count=int(count),
                evidence_ids=[event_id] if event_id else [],
                source="native",
                entity_key=str(entity),
            )
        )
    footholds: dict[str, StoredAlert] = {}
    for row in store.execute(foothold_sql() + " ORDER BY priv.event_time").fetchall():
        event_id, when, user_name, priv_ip, action, resource, web_ip, web_t0 = row
        web_key = str(web_ip or event_id)
        footholds[web_key] = _alert(
            analytic_id="HW-FOOTHOLD-001",
            title="Web activity followed by cloud privilege change",
            severity="critical",
            start=_as_dt(web_t0),
            end=_as_dt(when),
            description=(
                "A source address with web login or suspicious web requests later appears "
                "on a privileged cloud change, either directly or through a signed-in user."
            ),
            tactics=["initial-access", "privilege-escalation"],
            techniques=["T1190", "T1098.003"],
            entities=entities_for(user=user_name, ip=web_ip or priv_ip, resource=resource or action),
            evidence_count=1,
            evidence_ids=[event_id] if event_id else [],
            source="native",
            entity_key=str(web_ip or user_name or event_id),
        )
    alerts.extend(footholds.values())
    for sql, analytic, title, tactics, techniques, severity in (
        (
            kerberoast_sql(),
            "HW-KERB-001",
            "Kerberoasting: service tickets for many services",
            ["credential-access"],
            ["T1558.003"],
            "high",
        ),
        (
            kerberoast_rc4_sql(),
            "HW-KERB-002",
            "RC4 service ticket for a user-run service",
            ["credential-access"],
            ["T1558.003"],
            "medium",
        ),
        (
            mfa_fatigue_sql(),
            "HW-MFA-001",
            "Repeated MFA failures for one user",
            ["credential-access"],
            ["T1621"],
            "high",
        ),
        (
            slow_spray_sql(),
            "HW-SPRAY-004",
            "Failures across many accounts from an address with no successes",
            ["credential-access"],
            ["T1110.003"],
            "high",
        ),
        (
            federated_credential_sql(),
            "HW-APP-001",
            "Federated credential added to an application",
            ["persistence"],
            ["T1098.001"],
            "high",
        ),
        (
            tool_user_agent_sql(),
            "HW-TOOL-001",
            "Requests from an Azure attack tool",
            ["discovery"],
            ["T1087.004"],
            "high",
        ),
        (
            owner_added_sql(),
            "HW-OWNER-001",
            "Another account made owner of an application",
            ["persistence"],
            ["T1098"],
            "medium",
        ),
        (
            source_anchor_sql(),
            "HW-ANCHOR-001",
            "User's on-premises anchor changed in the cloud",
            ["persistence", "defense-evasion"],
            ["T1098"],
            "medium",
        ),
        (
            mailbox_sweep_sql(),
            "HW-MAIL-001",
            "One application read many mailboxes",
            ["collection"],
            ["T1114.002"],
            "medium",
        ),
        (
            device_code_sql(),
            "HW-DEVICECODE-001",
            "Sign-in through the device code flow",
            ["credential-access"],
            ["T1528"],
            "medium",
        ),
        (
            user_agent_rotation_sql(),
            "HW-UA-001",
            "Many operating systems for one user from one address",
            ["defense-evasion", "initial-access"],
            ["T1078.004"],
            "high",
        ),
        (
            service_principal_burst_sql(tuning.threshold("HW-SPN-002")),
            "HW-SPN-002",
            "Many service principals created in a burst",
            ["persistence"],
            ["T1136.003"],
            "high",
        ),
        (
            root_console_without_mfa_sql(),
            "HW-AWS-001",
            "AWS root sign-in without MFA",
            ["initial-access", "privilege-escalation"],
            ["T1078.004"],
            "high",
        ),
        (
            foreign_access_key_sql(),
            "HW-AWS-002",
            "Access key created for another IAM user",
            ["persistence"],
            ["T1098.001"],
            "medium",
        ),
        (
            admin_policy_sql(),
            "HW-AWS-003",
            "IAM policy allows every action on every resource",
            ["privilege-escalation", "persistence"],
            ["T1098"],
            "high",
        ),
        (
            assume_role_denied_sql(),
            "HW-AWS-004",
            "Repeated denied role assumptions",
            ["discovery", "privilege-escalation"],
            ["T1580"],
            "medium",
        ),
        (
            lockout_spread_sql(),
            "HW-SPRAY-006",
            "Accounts locked out from one address",
            ["credential-access"],
            ["T1110"],
            "high",
        ),
        (
            agent_paced_sql(),
            "HW-AGENT-001",
            "Session worked in agent turns from an unfamiliar network",
            ["execution", "discovery"],
            ["T1059"],
            "medium",
        ),
        (
            tireless_session_sql(),
            "HW-AGENT-002",
            "Identity worked for 12 hours without a break from an unfamiliar network",
            ["collection"],
            ["T1078"],
            "medium",
        ),
        (
            unvouched_change_sql(),
            "HW-STAGE-001",
            "Sensitive change from a network the identity never used",
            ["privilege-escalation", "persistence", "defense-evasion", "credential-access"],
            ["T1078"],
            "high",
        ),
        (
            model_abuse_sql(),
            "HW-AI-001",
            "AI models invoked after checking or unlocking model access",
            ["impact"],
            ["T1496"],
            "high",
        ),
        (
            agent_on_server_sql(),
            "HW-AGENT-003",
            "Coding agent or agent settings on a server",
            ["execution", "persistence"],
            ["T1059", "T1543"],
            "high",
        ),
        (
            agent_blocked_sql(),
            "HW-AGENT-004",
            "Agent kept trying tool calls its guards blocked",
            ["execution"],
            ["T1059"],
            "medium",
        ),
        (
            agent_secret_upload_sql(),
            "HW-AGENT-005",
            "Agent read credentials, then sent data out",
            ["credential-access", "exfiltration"],
            ["T1552", "T1567"],
            "high",
        ),
    ):
        for entity, count, t0, t1, user_name, source_ip, host, detail in store.execute(sql).fetchall():
            # Deployment pipelines add federated credentials and create service principals as
            # routine work. A change made by an application rather than a person stays
            # reported, one level lower.
            by_application = analytic in {"HW-APP-001", "HW-SPN-002"} and bool(user_name) and "@" not in str(user_name)
            alerts.append(
                _alert(
                    analytic_id=analytic,
                    title=title,
                    severity="medium" if by_application else severity,
                    start=_as_dt(t0),
                    end=_as_dt(t1),
                    description=f"{title}: {detail}.",
                    tactics=tactics,
                    techniques=techniques,
                    entities=entities_for(
                        user=user_name, ip=source_ip, host=host, session=_agent_session(analytic, entity)
                    ),
                    evidence_count=int(count),
                    evidence_ids=[],
                    source="native",
                    entity_key=str(entity),
                )
            )
    for entity, count, t0, t1, user_name, source_ip, _host, detail, established in store.execute(
        graph_enumeration_sql()
    ).fetchall():
        # An address with sign-ins on earlier days is most often an admin export from the office.
        where = "an address with sign-ins on earlier days" if established else "a new address"
        alerts.append(
            _alert(
                analytic_id="HW-GRAPH-002",
                title="Broad directory enumeration through Graph",
                severity="medium" if established else "high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=f"Broad directory enumeration through Graph: {detail}, {int(count)} reads from {where}.",
                tactics=["discovery"],
                techniques=["T1087.004"],
                entities=entities_for(user=user_name, ip=source_ip),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for entity, count, t0, t1, user_name, ips in store.execute(alternating_address_sql()).fetchall():
        addresses = list(dict.fromkeys(str(ip) for ip in ips))[:6]
        alerts.append(
            _alert(
                analytic_id="HW-SESSION-001",
                title="Sign-ins for one user alternate between networks",
                severity="medium",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"Sign-ins for one user alternate between networks: {user_name} signed in from "
                    f"{', '.join(addresses)} in turn within 10 minutes, {int(count)} time(s). A session "
                    "or token used from two places at once looks like this."
                ),
                tactics=["credential-access", "lateral-movement"],
                techniques=["T1550.004", "T1185"],
                entities=entities_for(user=user_name) + [Entity("ip", ip[:200]) for ip in addresses],
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for entity, count, t0, t1, user_name, ips, countries in store.execute(okta_session_addresses_sql()).fetchall():
        addresses = [str(ip) for ip in ips][:6]
        abroad = int(countries or 0) > 1
        alerts.append(
            _alert(
                analytic_id="HW-SESSION-002",
                title="Okta session used from more than one address",
                severity="high" if abroad else "medium",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"Okta session used from more than one address: {user_name} had {int(count)} session(s) "
                    f"seen from two or more of {', '.join(addresses)} within 10 minutes"
                    + (", in more than one country" if abroad else "")
                    + ". A stolen session cookie or a phishing proxy relaying the sign-in looks like this."
                ),
                tactics=["credential-access", "lateral-movement"],
                techniques=["T1539", "T1185"],
                entities=entities_for(user=user_name) + [Entity("ip", ip[:200]) for ip in addresses],
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for count, t0, t1, users, addresses, ips in store.execute(distributed_spray_sql()).fetchall():
        alerts.append(
            _alert(
                analytic_id="HW-SPRAY-005",
                title="Password spray spread across many addresses",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"{int(users)} accounts failed from {int(addresses)} public addresses that never signed in "
                    "successfully, each failing for 3 or more accounts."
                ),
                tactics=["credential-access"],
                techniques=["T1110.003"],
                entities=[Entity("ip", str(ip)[:200]) for ip in list(ips)[:MAX_SPRAY_ADDRESSES]],
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key="spray|" + ",".join(str(ip) for ip in list(ips)[:MAX_SPRAY_ADDRESSES]),
            )
        )
    for entity, count, t0, t1, app, source_ip, actor, by_person in store.execute(app_new_address_sql()).fetchall():
        changed_by = f" made by {actor}" if actor else ""
        alerts.append(
            _alert(
                analytic_id="HW-APP-002",
                title="Application used from a new address after a credential change",
                # A change made by another application is usually a rotation pipeline.
                severity="high" if by_person else "medium",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=(
                    f"{app} signed in {int(count)} times from an address it had not used before, "
                    f"within 7 days of a credential or consent change{changed_by}."
                ),
                tactics=["persistence"],
                techniques=["T1078.004"],
                entities=entities_for(user=str(app), ip=source_ip),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    alerts.extend(_encoded_powershell(store))
    for row in store.execute(chain_sql()).fetchall():
        entity, entity_type, _sess, sequence, t0, t1, classes, new_ip = row
        if not interesting_sequence(str(sequence)):
            continue
        kind = str(entity_type) if entity_type in {"user", "ip", "host"} else "host"
        named = {kind: str(entity)}
        if new_ip and kind != "ip":
            named["ip"] = str(new_ip)
        alerts.append(
            _alert(
                analytic_id="HW-CHAIN-001",
                title="Scripted tool chain across attack stages",
                severity="high",
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=f"Ordered activity classes for one entity: {sequence}.",
                tactics=["execution"],
                techniques=["T1059"],
                entities=entities_for(**named),
                evidence_count=int(classes),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    for row in store.execute(vendor_sql()).fetchall():
        event_id, t0, t1, title, severity, user_name, source_ip, host, dataset, mitre, count = row
        techniques = [str(mitre)] if mitre else []
        start = _as_dt(t0)
        alerts.append(
            _alert(
                analytic_id="HW-VENDOR-001",
                title=str(title or f"Imported alert from {dataset}"),
                severity=_vendor_severity(severity),
                start=start,
                end=_as_dt(t1),
                description=str(title or "Alert imported from a source detection."),
                tactics=[],
                techniques=techniques,
                entities=entities_for(user=user_name, ip=source_ip, host=host),
                evidence_count=int(count),
                evidence_ids=[event_id] if event_id else [],
                source="native",
                entity_key="|".join(
                    [
                        str(dataset or ""),
                        str(title or ""),
                        start.strftime("%Y-%m-%dT%H:%M:%S.%f") if start else "",
                    ]
                ),
            )
        )
    return alerts


@dataclass
class _PowerShellGroup:
    host: str | None
    user: str | None
    start: datetime | None
    end: datetime | None
    event_ids: list[str] = field(default_factory=list)
    reasons: set[str] = field(default_factory=set)
    encoded: bool = True

    def alert(self) -> StoredAlert:
        kind = "Encoded PowerShell" if self.encoded else "PowerShell"
        return _alert(
            analytic_id="HW-PS-001",
            title=f"{kind} that downloads or runs code",
            severity="high",
            start=self.start,
            end=self.end,
            description=f"{kind} " + "; ".join(sorted(self.reasons)) + ".",
            tactics=["execution"],
            techniques=["T1059.001", "T1027"],
            entities=entities_for(host=self.host, user=self.user),
            evidence_count=len(self.event_ids),
            evidence_ids=self.event_ids[:50],
            source="native",
            entity_key=str(self.host),
        )


def _organization_domains(store: CaseStore) -> frozenset[str]:
    """Mail domains that at least 5 distinct accounts sign in with.

    The threshold keeps a handful of guest or partner accounts from making their domain
    look like the organization's own.
    """
    rows = store.execute(
        """
        SELECT lower(split_part(user_name, '@', 2)) AS domain
        FROM events
        WHERE log_service = 'signinlogs' AND event_outcome = 'success' AND user_name LIKE '%_@_%._%'
        GROUP BY 1
        HAVING count(DISTINCT lower(user_name)) >= 5
        """
    ).fetchall()
    return frozenset(str(domain) for (domain,) in rows if domain)


def _encoded_powershell(store: CaseStore) -> list[StoredAlert]:
    """PowerShell that downloads and runs code, encoded or written out on the command line.

    Decoding happens here because SQL cannot read UTF-16 base64. An encoded start is also
    reported for a risky parent alone; an inline one needs a malicious action as well.
    Starts on one host within 30 minutes of each other become one alert.
    """
    found: list[StoredAlert] = []
    group: _PowerShellGroup | None = None
    # Encoded starts with nothing bad found in them, by host: one low alert for each host.
    plain: dict[str | None, list[tuple[str, datetime | None, str | None, bool]]] = {}
    domains = _organization_domains(store)
    for event_id, when, host, user, command_line, parent in store.execute(encoded_powershell_rows_sql()).fetchall():
        text = str(command_line)
        encoded = decode_encoded_command(text) is not None
        if encoded:
            reasons = encoded_powershell_reasons(text, parent, domains)
        else:
            reasons = inline_powershell_reasons(text, parent, domains)
        if not reasons:
            if has_encoded_command(text) and not started_by_management_agent(parent):
                plain.setdefault(host, []).append((str(event_id), _as_dt(when), user, encoded))
            continue
        start = _as_dt(when)
        if (
            group is not None
            and group.host == host
            and start is not None
            and group.end is not None
            and (start - group.end).total_seconds() <= 1800
        ):
            group.end = start
            group.event_ids.append(str(event_id))
            group.reasons.update(reasons)
            group.encoded = group.encoded or encoded
            continue
        if group is not None:
            found.append(group.alert())
        group = _PowerShellGroup(host, user, start, start, [str(event_id)], set(reasons), encoded)
    if group is not None:
        found.append(group.alert())
    for host, starts in plain.items():
        times = [when for _event_id, when, _user, _read in starts if when is not None]
        unread = sum(1 for _event_id, _when, _user, read in starts if not read)
        if unread == len(starts):
            finding = "None of the commands could be decoded, as happens when the log cut the command line short"
        elif unread:
            finding = f"Nothing in the decoded commands matched a known bad pattern; {unread} could not be decoded"
        else:
            finding = "Nothing in the decoded commands matched a known bad pattern"
        found.append(
            _alert(
                analytic_id="HW-PS-002",
                title="PowerShell started with an encoded command",
                severity="low",
                start=min(times, default=None),
                end=max(times, default=None),
                description=(
                    f"PowerShell was started with an encoded command {len(starts)} time(s) on this host. "
                    f"{finding}. No deployment agent started them. Encoding hides a command from anyone "
                    "reading the process log."
                ),
                tactics=["execution", "defense-evasion"],
                techniques=["T1059.001", "T1027.010"],
                entities=entities_for(host=host, user=starts[0][2]),
                evidence_count=len(starts),
                evidence_ids=[item[0] for item in starts[:50]],
                source="native",
                entity_key=str(host),
            )
        )
    return found


def _link_key(resolver: IdentityResolver) -> Callable[[Entity], tuple[str, str]]:
    """Chain key for an entity: user names go through the resolver so one account's names join."""

    def key(entity: Entity) -> tuple[str, str]:
        if entity.type == "user":
            return ("user", resolver.user_key(entity.value))
        return entity.key()

    return key


def _simple_count(
    store: CaseStore,
    sql: str,
    *,
    analytic: str,
    title: str,
    severity: str,
    tactics: list[str],
    techniques: list[str],
    description: str,
) -> list[StoredAlert]:
    found: list[StoredAlert] = []
    for row in store.execute(sql).fetchall():
        entity, _bucket_or_n, *rest = row
        # cadence returns entity, bucket, n_times, t0, t1, med_gap
        # spray returns entity, n, t0, t1
        if len(row) >= 6:
            _entity, _bucket, count, t0, t1, med = row
            detail = f"{description} Median gap {int(med)} ms, {int(count)} distinct timestamps."
        else:
            _entity, count, t0, t1 = row[:4]
            detail = f"{description} Count {int(count)}."
        found.append(
            _alert(
                analytic_id=analytic,
                title=title,
                severity=severity,
                start=_as_dt(t0),
                end=_as_dt(t1),
                description=detail,
                tactics=tactics,
                techniques=techniques,
                entities=entities_for(ip=str(entity)),
                evidence_count=int(count),
                evidence_ids=[],
                source="native",
                entity_key=str(entity),
            )
        )
    return found


def _with_target(entities: list[Entity], target_user: object) -> list[Entity]:
    """Keep the principal a role change applied to, as well as the actor."""
    if not target_user:
        return entities
    value = str(target_user).strip()
    if not value:
        return entities
    if any(entity.type == "user" and entity.value.lower() == value.lower() for entity in entities):
        return entities
    return [*entities, Entity("user", value[:200])]


def _alert(
    *,
    analytic_id: str,
    title: str,
    severity: str,
    start: datetime | None,
    end: datetime | None,
    description: str,
    tactics: list[str],
    techniques: list[str],
    entities: list[Entity],
    evidence_count: int,
    evidence_ids: list[str],
    source: str,
    entity_key: str,
) -> StoredAlert:
    return StoredAlert(
        alert_id=make_alert_id(
            analytic_id,
            entity_key,
            start,
            f"{end.isoformat() if end else ''}|{evidence_count}|{title}",
        ),
        analytic_id=analytic_id,
        title=title,
        severity=severity if severity in _SEVERITY_ORDER else "medium",
        event_time=start,
        end_time=end or start,
        description=redact_text(description).text,
        tactics=tactics,
        techniques=techniques,
        entities=entities,
        evidence_count=evidence_count,
        evidence_ids=evidence_ids[:8],
        source=source,
    )


def _insert_alerts(store: CaseStore, alerts: list[StoredAlert]) -> None:
    rows = []
    for alert in alerts:
        rows.append(
            (
                alert.alert_id,
                alert.analytic_id,
                alert.title,
                alert.severity,
                alert.event_time,
                alert.end_time,
                alert.description,
                ",".join(alert.tactics),
                ",".join(alert.techniques),
                json.dumps([{"type": item.type, "value": item.value} for item in alert.entities]),
                alert.evidence_count,
                json.dumps(alert.evidence_ids),
                alert.source,
            )
        )
    if rows:
        store.con.executemany(
            """
            INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (alert_id) DO NOTHING
            """,
            rows,
        )


def _as_dt(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    return None


def _vendor_severity(value: object) -> str:
    text = str(value or "medium").lower()
    if text in _SEVERITY_ORDER:
        return text
    return "medium"


def packaged_rules_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "rules" / "sigma"


def load_rule_dirs(
    directories: Sequence[Path], placeholders: Mapping[str, tuple[str, ...]] | None = None
) -> tuple[list[CompiledRule], list[RuleFailure]]:
    """Load rules from each directory in turn, filling expand placeholders from placeholders.

    A rule whose id was already loaded is reported and skipped, so a copy of a rule in a
    second directory cannot double its alerts.
    """
    rules: list[CompiledRule] = []
    failures: list[RuleFailure] = []
    first_seen: dict[str, str] = {}
    for directory in directories:
        loaded, failed = load_rules(directory, placeholders)
        failures.extend(failed)
        for rule in loaded:
            if rule.rule_id in first_seen:
                failures.append(
                    RuleFailure(
                        rule.path, rule.title, f"duplicate rule id, first loaded from {first_seen[rule.rule_id]}"
                    )
                )
                continue
            first_seen[rule.rule_id] = rule.path
            rules.append(rule)
    return rules, failures


RECURRING_MIN_DAYS = 3
_MAX_SPAN_DAYS = 366


def _identity_key(alert: StoredAlert) -> str:
    users = sorted(e.value.lower() for e in alert.entities if e.type == "user")
    if users:
        return "user:" + users[0]
    ips = sorted(e.value for e in alert.entities if e.type == "ip")
    if ips:
        return "ip:" + ips[0]
    hosts = sorted(e.value.lower() for e in alert.entities if e.type == "host")
    return "host:" + (hosts[0] if hosts else "")


def _agent_session(analytic: str, entity: object) -> str | None:
    """The agent session an agent check grouped on, when the telemetry named one. Without a
    session id the check groups on the user or host and the day, which is no session."""
    if analytic not in {"HW-AGENT-004", "HW-AGENT-005"}:
        return None
    key = str(entity).removeprefix("agent|")
    return key if key and "|" not in key else None


_INTERNAL_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)


def _internal_ip(value: str) -> bool:
    """Internal addresses (pods, DHCP clients) churn daily, so they say nothing about rarity."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return True
    return any(addr in net for net in _INTERNAL_NETS if net.version == addr.version)


def _alert_days(alert: StoredAlert) -> set[date]:
    """Calendar days an alert's activity covers.

    Only a dense alert, with at least one event an hour across its span, counts every day
    it spans. Session analytics only run across days when the activity never paused, so
    they are dense; an alert that links two events days apart (a foothold tied to a later
    privilege change) is not, and counts only its first day, as before. The span is capped
    so a bad end time cannot make this expensive.
    """
    if not alert.event_time:
        return set()
    first = alert.event_time.date()
    end = alert.end_time if alert.end_time and alert.end_time > alert.event_time else alert.event_time
    span = min((end.date() - first).days, _MAX_SPAN_DAYS)
    hours = (end - alert.event_time).total_seconds() / 3600
    if span == 0 or alert.evidence_count < hours:
        return {first}
    return {first + timedelta(days=offset) for offset in range(span + 1)}


def collapse_recurring(alerts: list[StoredAlert]) -> list[StoredAlert]:
    """Fold an analytic that fires for the same identity on many days into one low alert.

    Automation (backup jobs, controllers, sync accounts) repeats daily; most intrusions in
    a case do not. The folded alert keeps the span and counts so nothing is hidden, but it
    stops one service account from producing hundreds of high alerts. A long-running
    intrusion that recurs daily is folded too, which is why the result stays an alert.

    An alert counts every day its own span covers, not just its first: a session-based
    analytic over an application that polls without a gap produces one alert that runs
    the whole case, and that is the same routine as one alert a day.
    """
    groups: dict[tuple[str, str], list[StoredAlert]] = {}
    for alert in alerts:
        groups.setdefault((alert.analytic_id, _identity_key(alert)), []).append(alert)
    out: list[StoredAlert] = []
    for (analytic, key), items in groups.items():
        days = {day for a in items for day in _alert_days(a)}
        if len(days) < RECURRING_MIN_DAYS or key.endswith(":"):
            out.extend(items)
            continue
        # Rarity check: an occurrence from a source address this identity used on no other day
        # is not routine (a stolen admin doing what the admin does daily, from somewhere new).
        ip_days: dict[str, set[date]] = {}
        for a in items:
            for e in a.entities:
                if e.type == "ip" and a.event_time and not _internal_ip(e.value):
                    ip_days.setdefault(e.value, set()).update(_alert_days(a))
        novel = [a for a in items if any(e.type == "ip" and len(ip_days.get(e.value, ())) == 1 for e in a.entities)]
        if novel:
            out.extend(novel)
            novel_ids = {id(a) for a in novel}
            items = [a for a in items if id(a) not in novel_ids]
            days = {day for a in items for day in _alert_days(a)}
            if len(days) < RECURRING_MIN_DAYS:
                out.extend(items)
                continue
        items.sort(key=lambda a: a.event_time or datetime.min)
        first = items[0]
        out.append(
            _alert(
                analytic_id=analytic,
                title=f"Recurring: {first.title}",
                severity="low",
                start=first.event_time,
                end=max((a.end_time or a.event_time) for a in items if a.event_time),
                description=(
                    f"{len(items)} alerts on {len(days)} days for {key}; folded as routine. {first.description}"
                ),
                tactics=first.tactics,
                techniques=first.techniques,
                entities=first.entities,
                evidence_count=sum(a.evidence_count for a in items),
                evidence_ids=[e for a in items for e in a.evidence_ids][:8],
                source=first.source,
                entity_key=f"recurring|{key}",
            )
        )
    return out
