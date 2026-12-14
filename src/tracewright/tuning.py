"""Load an analyst's tuning file and apply it to detection results.

A tuning file adjusts detection for one environment: it allows known activity, changes an
analytic's severity or count threshold, changes a Sigma correlation rule's timespan or
threshold, names user accounts that belong together, and lists the values of the %name%
placeholders that Sigma rules with the expand modifier use. It
is read with yaml.safe_load and checked strictly. A misspelled key or a malformed entry
stops detection with an error rather than being skipped, because a tuning entry that is
quietly ignored, or quietly wider than intended, changes what an investigation sees.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Protocol

import yaml

from tracewright.detect.native import THRESHOLD_DEFAULTS
from tracewright.detect.sigma import CompiledRule, RuleError, parse_threshold, parse_timespan
from tracewright.identity import IdentityResolver, valid_domain
from tracewright.models import Entity

MAX_TUNING_BYTES = 1024 * 1024
MAX_ENTRIES = 10_000
MAX_THRESHOLD = 1_000_000
LEVELS = ("critical", "high", "medium", "low", "info")
# An allow-list range wider than these would hide most of the internet or a whole network.
MIN_PREFIX = {4: 8, 6: 16}

_ANALYTIC = re.compile(r"TW-[A-Z0-9]+(-[A-Z0-9]+)*|sigma:[^\x00-\x1f\x7f]{1,200}")
_TOP_KEYS = frozenset(
    {"version", "domains", "identities", "suppress", "severity", "thresholds", "correlations", "placeholders"}
)
_PLACEHOLDER_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
# A Sigma value expands to at most this many alternatives, see detect.sigma.
MAX_PLACEHOLDER_VALUES = 512
_CORRELATION_KEYS = frozenset({"timespan", "condition"})
_SUPPRESS_KEYS = frozenset({"analytic", "user", "ip", "host", "reason", "expires"})
_IDENTITY_KEYS = frozenset({"user", "also"})

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class TuningError(ValueError):
    pass


class TunableAlert(Protocol):
    analytic_id: str
    severity: str
    entities: list[Entity]


@dataclass(frozen=True)
class Suppression:
    entry: int
    analytic: str
    reason: str
    user: str | None = None
    ip: Network | None = None
    host: str | None = None
    expires: date | None = None


@dataclass(frozen=True)
class CorrelationChange:
    """A new timespan, a new condition, or both, for one correlation rule."""

    seconds: int | None = None
    condition: tuple[tuple[str, float], ...] | None = None

    def as_dict(self) -> dict[str, object]:
        found: dict[str, object] = {}
        if self.seconds is not None:
            found["timespan_seconds"] = self.seconds
        if self.condition is not None:
            found["condition"] = {op: _number(value) for op, value in self.condition}
        return found


@dataclass(frozen=True)
class Tuning:
    path: str = ""
    sha256: str = ""
    domains: frozenset[str] = frozenset()
    aliases: dict[str, str] = field(default_factory=dict)
    suppressions: tuple[Suppression, ...] = ()
    severity: dict[str, str] = field(default_factory=dict)
    thresholds: dict[str, int] = field(default_factory=dict)
    # Keyed by the lowercased analytic id, sigma: and the rule's id.
    correlations: dict[str, CorrelationChange] = field(default_factory=dict)
    # Keyed by placeholder name as the rules write it between percent signs.
    placeholders: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def threshold(self, analytic: str) -> int:
        return self.thresholds.get(analytic, THRESHOLD_DEFAULTS[analytic])


@dataclass
class TuningReport:
    path: str = ""
    sha256: str = ""
    suppressed: int = 0
    by_entry: list[dict[str, object]] = field(default_factory=list)
    expired: list[dict[str, object]] = field(default_factory=list)
    severity_changed: int = 0
    thresholds: dict[str, int] = field(default_factory=dict)
    correlations: dict[str, dict[str, object]] = field(default_factory=dict)

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "suppressed": self.suppressed,
            "by_entry": self.by_entry,
            "expired": self.expired,
            "severity_changed": self.severity_changed,
            "thresholds": self.thresholds,
            "correlations": self.correlations,
        }


def load_tuning(path: Path) -> Tuning:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise TuningError(f"cannot read tuning file {path}: {type(exc).__name__}") from exc
    if size > MAX_TUNING_BYTES:
        raise TuningError(f"tuning file is larger than {MAX_TUNING_BYTES} bytes")
    raw = path.read_bytes()
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise TuningError(f"tuning file is not valid YAML: {type(exc).__name__}") from exc
    tuning = parse_tuning(data)
    return Tuning(
        path=path.name,
        sha256=hashlib.sha256(raw).hexdigest(),
        domains=tuning.domains,
        aliases=tuning.aliases,
        suppressions=tuning.suppressions,
        severity=tuning.severity,
        thresholds=tuning.thresholds,
        correlations=tuning.correlations,
        placeholders=tuning.placeholders,
    )


def parse_tuning(data: object) -> Tuning:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise TuningError("tuning file must be a mapping")
    unknown = sorted(str(key) for key in data if key not in _TOP_KEYS)
    if unknown:
        raise TuningError(f"unknown tuning keys: {', '.join(unknown)}")
    if data.get("version", 1) != 1:
        raise TuningError("tuning version must be 1")
    domains = frozenset(_domains(data.get("domains")))
    aliases = _identities(data.get("identities"))
    suppressions = tuple(_suppressions(data.get("suppress")))
    severity = _severity(data.get("severity"))
    thresholds = _thresholds(data.get("thresholds"))
    correlations = _correlations(data.get("correlations"))
    placeholders = _placeholders(data.get("placeholders"))
    return Tuning(
        domains=domains,
        aliases=aliases,
        suppressions=suppressions,
        severity=severity,
        thresholds=thresholds,
        correlations=correlations,
        placeholders=placeholders,
    )


def _list(value: object, name: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise TuningError(f"{name} must be a list")
    if len(value) > MAX_ENTRIES:
        raise TuningError(f"{name} has more than {MAX_ENTRIES} entries")
    return value


def _mapping(value: object, name: str) -> dict[Any, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TuningError(f"{name} must be a mapping")
    if len(value) > MAX_ENTRIES:
        raise TuningError(f"{name} has more than {MAX_ENTRIES} entries")
    return value


def _text(value: object, name: str, limit: int = 300) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TuningError(f"{name} must be a non-empty string")
    if len(value) > limit or any(ord(char) < 32 for char in value):
        raise TuningError(f"{name} must be one line of at most {limit} characters")
    return value.strip()


def _placeholders(value: object) -> dict[str, tuple[str, ...]]:
    found: dict[str, tuple[str, ...]] = {}
    for key, items in _mapping(value, "placeholders").items():
        if not isinstance(key, str) or not _PLACEHOLDER_NAME.fullmatch(key):
            raise TuningError("placeholders names must be letters, digits, '_', '.' or '-', at most 64 characters")
        name = f"placeholders {key}"
        listed = [items] if isinstance(items, str) else _list(items, name)
        if not listed:
            raise TuningError(f"{name} must list at least one value")
        if len(listed) > MAX_PLACEHOLDER_VALUES:
            raise TuningError(f"{name} has more than {MAX_PLACEHOLDER_VALUES} values")
        # A value of only wildcards would make a rule's filter pass over everything, which
        # hides every alert the rule would raise.
        found[key] = tuple(dict.fromkeys(_pattern(item, f"{name} value", 1024) for item in listed))
    return found


def _domains(value: object) -> list[str]:
    found: list[str] = []
    for index, item in enumerate(_list(value, "domains"), 1):
        domain = _text(item, f"domains entry {index}", 253).lower().rstrip(".")
        if not valid_domain(domain):
            raise TuningError(f"domains entry {index} is not a domain name")
        found.append(domain)
    return found


def _identities(value: object) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for index, item in enumerate(_list(value, "identities"), 1):
        name = f"identities entry {index}"
        if not isinstance(item, dict):
            raise TuningError(f"{name} must be a mapping")
        unknown = sorted(str(key) for key in item if key not in _IDENTITY_KEYS)
        if unknown:
            raise TuningError(f"{name} has unknown keys: {', '.join(unknown)}")
        user = _text(item.get("user"), f"{name} user", 200)
        also = _list(item.get("also"), f"{name} also")
        if not also:
            raise TuningError(f"{name} also must list at least one other name")
        for other in also:
            alias = _text(other, f"{name} also", 200).lower()
            previous = aliases.get(alias)
            if previous is not None and previous != user.lower():
                raise TuningError(f"{name}: {alias!r} is already an alias of {previous!r}")
            aliases[alias] = user.lower()
    targets = set(aliases.values())
    chained = sorted(alias for alias in aliases if alias in targets)
    if chained:
        raise TuningError(f"identities: {chained[0]!r} is both an alias and a user; list each person once")
    return aliases


def _analytic(value: object, name: str) -> str:
    text = _text(value, name, 210)
    if not _ANALYTIC.fullmatch(text):
        raise TuningError(f"{name} must be a native id such as TW-CRED-001 or a Sigma id such as sigma:tw-inbox-rule")
    return text


def _pattern(value: object, name: str, limit: int = 200) -> str:
    text = _text(value, name, limit)
    if not text.strip("*?"):
        raise TuningError(f"{name} matches every value; name the account or host")
    return text


def _network(value: object, name: str) -> Network:
    text = _text(value, name, 64)
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise TuningError(f"{name} is not an address or CIDR range") from exc
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise TuningError(f"{name} is wider than /{MIN_PREFIX[network.version]}")
    return network


def _suppressions(value: object) -> list[Suppression]:
    found: list[Suppression] = []
    for index, item in enumerate(_list(value, "suppress"), 1):
        name = f"suppress entry {index}"
        if not isinstance(item, dict):
            raise TuningError(f"{name} must be a mapping")
        unknown = sorted(str(key) for key in item if key not in _SUPPRESS_KEYS)
        if unknown:
            raise TuningError(f"{name} has unknown keys: {', '.join(unknown)}")
        if not any(item.get(key) is not None for key in ("user", "ip", "host")):
            raise TuningError(f"{name} needs a user, ip or host; an analytic cannot be allowed everywhere")
        expires = item.get("expires")
        # YAML reads 2027-06-30 as a date and 2027-06-30 10:00 as a datetime; only the first is accepted.
        if expires is not None and (not isinstance(expires, date) or isinstance(expires, datetime)):
            raise TuningError(f"{name} expires must be a date such as 2027-06-30")
        found.append(
            Suppression(
                entry=index,
                analytic=_analytic(item.get("analytic"), f"{name} analytic"),
                reason=_text(item.get("reason"), f"{name} reason"),
                user=_pattern(item["user"], f"{name} user") if item.get("user") is not None else None,
                ip=_network(item["ip"], f"{name} ip") if item.get("ip") is not None else None,
                host=_pattern(item["host"], f"{name} host") if item.get("host") is not None else None,
                expires=expires,
            )
        )
    return found


def _severity(value: object) -> dict[str, str]:
    found: dict[str, str] = {}
    for key, level in _mapping(value, "severity").items():
        analytic = _analytic(key, "severity key")
        if level not in LEVELS:
            raise TuningError(f"severity for {analytic} must be one of {', '.join(LEVELS)}")
        found[analytic.lower()] = str(level)
    return found


def _thresholds(value: object) -> dict[str, int]:
    found: dict[str, int] = {}
    for key, count in _mapping(value, "thresholds").items():
        if key not in THRESHOLD_DEFAULTS:
            raise TuningError(f"thresholds key {key!r} must be one of {', '.join(sorted(THRESHOLD_DEFAULTS))}")
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_THRESHOLD:
            raise TuningError(f"threshold for {key} must be a whole number from 1 to {MAX_THRESHOLD}")
        found[str(key)] = count
    return found


def _correlations(value: object) -> dict[str, CorrelationChange]:
    found: dict[str, CorrelationChange] = {}
    for key, item in _mapping(value, "correlations").items():
        analytic = _analytic(key, "correlations key")
        if not analytic.lower().startswith("sigma:"):
            raise TuningError(f"correlations key {analytic} must be a Sigma correlation rule such as sigma:tw-rule")
        name = f"correlations entry {analytic}"
        if not isinstance(item, dict):
            raise TuningError(f"{name} must be a mapping")
        unknown = sorted(str(entry) for entry in item if entry not in _CORRELATION_KEYS)
        if unknown:
            raise TuningError(f"{name} has unknown keys: {', '.join(unknown)}")
        if item.get("timespan") is None and item.get("condition") is None:
            raise TuningError(f"{name} needs a timespan, a condition, or both")
        try:
            seconds = parse_timespan(item["timespan"]) if item.get("timespan") is not None else None
            condition = tuple(parse_threshold(item["condition"])) if item.get("condition") is not None else None
        except RuleError as exc:
            raise TuningError(f"{name}: {exc}") from exc
        if analytic.lower() in found:
            raise TuningError(f"{name} is listed twice")
        found[analytic.lower()] = CorrelationChange(seconds=seconds, condition=condition)
    return found


def tune_correlations(rules: Sequence[CompiledRule], tuning: Tuning) -> None:
    """Apply the tuning file's correlation changes to loaded rules, in place.

    An entry that names no loaded correlation rule stops detection, as a misspelled key
    does, because a threshold that is quietly not applied leaves the rule at a value the
    analyst believes they changed.
    """
    by_analytic = {f"sigma:{rule.rule_id}".lower(): rule for rule in rules}
    for analytic, change in tuning.correlations.items():
        rule = by_analytic.get(analytic)
        if rule is None:
            raise TuningError(f"correlations entry {analytic} names no rule that loaded")
        correlation = rule.correlation
        if correlation is None:
            raise TuningError(f"correlations entry {analytic} names a rule that is not a correlation")
        if change.condition is not None and correlation.kind == "temporal_ordered":
            raise TuningError(f"correlations entry {analytic}: temporal_ordered takes no condition")
        if change.seconds is not None:
            correlation.seconds = change.seconds
        if change.condition is not None:
            correlation.condition = list(change.condition)


def _number(value: float) -> int | float:
    return int(value) if float(value).is_integer() else value


def resolver_for(tuning: Tuning, detected_domains: frozenset[str]) -> IdentityResolver:
    return IdentityResolver(domains=detected_domains | tuning.domains, aliases=tuning.aliases)


def apply_tuning[A: TunableAlert](
    alerts: Sequence[A], tuning: Tuning, resolver: IdentityResolver, today: date
) -> tuple[list[A], TuningReport]:
    """Drop allowed alerts and apply severity changes. Expired entries allow nothing."""
    report = TuningReport(
        path=tuning.path,
        sha256=tuning.sha256,
        thresholds=dict(tuning.thresholds),
        correlations={analytic: change.as_dict() for analytic, change in tuning.correlations.items()},
    )
    active: list[Suppression] = []
    for entry in tuning.suppressions:
        if entry.expires is not None and entry.expires < today:
            report.expired.append(
                {"entry": entry.entry, "analytic": entry.analytic, "expires": entry.expires.isoformat()}
            )
        else:
            active.append(entry)
    counts = dict.fromkeys((entry.entry for entry in active), 0)
    kept: list[A] = []
    for alert in alerts:
        match = next((entry for entry in active if _matches(entry, alert, resolver)), None)
        if match is not None:
            counts[match.entry] += 1
            report.suppressed += 1
            continue
        level = tuning.severity.get(alert.analytic_id.lower())
        if level is not None and level != alert.severity:
            alert.severity = level
            report.severity_changed += 1
        kept.append(alert)
    # Entries that allowed nothing are listed too: a stale or misspelled entry shows as zero.
    report.by_entry = [
        {"entry": entry.entry, "analytic": entry.analytic, "reason": entry.reason, "suppressed": counts[entry.entry]}
        for entry in active
    ]
    return kept, report


def _matches(entry: Suppression, alert: TunableAlert, resolver: IdentityResolver) -> bool:
    if alert.analytic_id.lower() != entry.analytic.lower():
        return False
    if entry.user is not None:
        pattern = resolver.user_key(entry.user)
        users = [resolver.user_key(item.value) for item in alert.entities if item.type == "user"]
        if not any(fnmatch.fnmatchcase(user, pattern) for user in users):
            return False
    if entry.ip is not None:
        network = entry.ip
        if not any(_in_network(item.value, network) for item in alert.entities if item.type == "ip"):
            return False
    if entry.host is not None:
        pattern = entry.host.lower()
        hosts = [item.value.strip().lower() for item in alert.entities if item.type == "host"]
        if not any(_host_matches(host, pattern) for host in hosts):
            return False
    return True


def _in_network(value: str, network: Network) -> bool:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.version == network.version and address in network


def _host_matches(host: str, pattern: str) -> bool:
    if fnmatch.fnmatchcase(host, pattern):
        return True
    # A pattern without a domain also matches the host's short name.
    return "." not in pattern and fnmatch.fnmatchcase(host.split(".", 1)[0], pattern)
