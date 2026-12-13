"""A small Sigma-compatible matcher.

This is an original implementation of a practical subset: selections, keyword lists,
boolean conditions, and the modifiers contains, startswith, endswith, re, all, gt,
gte, lt, lte, and cidr (IPv4 and IPv6). It exists so Tracewright can ship Apache-2.0
rules without a copyleft Sigma engine. A timeframe is accepted only as a count() over one
selection. Any other aggregation is rejected with a rule error.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from tracewright.netmatch import network_predicate
from tracewright.schema import FIELD_MAP, INT_COLUMNS, KEYWORD_COLUMNS

_COUNT = re.compile(
    r"^(?P<sel>[A-Za-z_][A-Za-z0-9_]*)\s*\|\s*count\(\s*\)\s*(?P<op>>=|<=|>|<)\s*(?P<n>\d+)\s*$",
    re.IGNORECASE,
)
_TIMEFRAME = re.compile(r"^(?P<n>\d+)\s*(?P<unit>[smhd])$", re.IGNORECASE)
_COUNT_OPS = {">": ">", ">=": ">=", "<": "<", "<=": "<="}
_TIMEFRAME_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}

_TACTIC = {
    "attack.reconnaissance": "reconnaissance",
    "attack.resource_development": "resource-development",
    "attack.initial_access": "initial-access",
    "attack.execution": "execution",
    "attack.persistence": "persistence",
    "attack.privilege_escalation": "privilege-escalation",
    "attack.defense_evasion": "defense-evasion",
    "attack.credential_access": "credential-access",
    "attack.discovery": "discovery",
    "attack.lateral_movement": "lateral-movement",
    "attack.collection": "collection",
    "attack.command_and_control": "command-and-control",
    "attack.exfiltration": "exfiltration",
    "attack.impact": "impact",
}


class RuleError(Exception):
    pass


@dataclass
class CompiledRule:
    rule_id: str
    title: str
    level: str
    description: str
    tactics: list[str]
    techniques: list[str]
    where_sql: str
    params: list[Any]
    path: str
    # Set together when the rule is `selection | count() > N` inside a timeframe.
    # timeframe is an interval literal built from a parsed integer, never raw rule text.
    timeframe: str | None = None
    count_op: str | None = None
    count_value: int | None = None


@dataclass
class RuleFailure:
    path: str
    title: str
    error: str


@dataclass
class _Name:
    name: str


@dataclass
class _Not:
    item: object


@dataclass
class _And:
    items: list[object]


@dataclass
class _Or:
    items: list[object]


def load_rules(directory: Path) -> tuple[list[CompiledRule], list[RuleFailure]]:
    rules: list[CompiledRule] = []
    failures: list[RuleFailure] = []
    if not directory.is_dir():
        failures.append(RuleFailure(str(directory), "", "rules directory not found"))
        return rules, failures
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            rules.append(compile_rule_file(path))
        except (RuleError, yaml.YAMLError, OSError) as exc:
            failures.append(RuleFailure(str(path), "", str(exc)[:300]))
    return rules, failures


def compile_rule_file(path: Path) -> CompiledRule:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise RuleError("rule file must be a mapping")
    return compile_rule(raw, source=str(path))


def compile_rule(raw: dict[str, Any], source: str = "") -> CompiledRule:
    title = str(raw.get("title") or "untitled rule")
    detection = raw.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError(f"{title}: detection.condition is required")
    selections = {key: value for key, value in detection.items() if key not in {"condition", "timeframe"}}
    if not selections:
        raise RuleError(f"{title}: no selections")
    condition = str(detection["condition"]).strip()
    count = _COUNT.fullmatch(condition)
    timeframe = _timeframe_interval(title, detection.get("timeframe")) if "timeframe" in detection else None
    if timeframe is not None and count is None:
        raise RuleError(f"{title}: timeframe requires one selection and count()")
    if count is not None and timeframe is None:
        raise RuleError(f"{title}: count() requires a timeframe")
    tactics, techniques = _tags(raw.get("tags") or [])
    level = _level(raw.get("level"))
    if count is not None and timeframe is not None:
        sel_name = count.group("sel")
        if sel_name not in selections:
            raise RuleError(f"{title}: unknown selection {sel_name}")
        sql, params = _selection_sql(sel_name, selections[sel_name])
        count_value = int(count.group("n"))
        if count_value > 1_000_000:
            raise RuleError(f"{title}: count threshold is too large")
        source_sql, source_params = _logsource_sql(raw.get("logsource") or {})
        where = f"({source_sql}) AND ({sql})" if source_sql else sql
        return CompiledRule(
            rule_id=str(raw.get("id") or title),
            title=title,
            level=level,
            description=str(raw.get("description") or "").strip(),
            tactics=tactics,
            techniques=techniques,
            where_sql=where,
            params=[*source_params, *params],
            path=source,
            timeframe=timeframe,
            count_op=_COUNT_OPS[count.group("op")],
            count_value=count_value,
        )
    fragments: dict[str, tuple[str, list[Any]]] = {}
    for name, body in selections.items():
        fragments[name] = _selection_sql(name, body)
    tree = _parse_condition(condition, list(selections))
    sql, params = _emit(tree, fragments)
    source_sql, source_params = _logsource_sql(raw.get("logsource") or {})
    where = f"({source_sql}) AND ({sql})" if source_sql else sql
    return CompiledRule(
        rule_id=str(raw.get("id") or title),
        title=title,
        level=level,
        description=str(raw.get("description") or "").strip(),
        tactics=tactics,
        techniques=techniques,
        where_sql=where,
        params=[*source_params, *params],
        path=source,
    )


def _level(value: object) -> str:
    level = str(value or "medium").lower()
    if level not in {"critical", "high", "medium", "low", "informational"}:
        level = "medium"
    if level == "informational":
        return "info"
    return level


def _timeframe_interval(title: str, value: object) -> str:
    if not isinstance(value, str):
        raise RuleError(f"{title}: timeframe must be a duration such as 5m")
    match = _TIMEFRAME.fullmatch(value.strip())
    if match is None:
        raise RuleError(f"{title}: timeframe must be a duration such as 5m")
    amount = int(match.group("n"))
    if amount < 1 or amount > 100_000:
        raise RuleError(f"{title}: timeframe is out of range")
    seconds = amount * _TIMEFRAME_UNIT[match.group("unit").lower()]
    return f"{seconds} seconds"


def _tags(tags: object) -> tuple[list[str], list[str]]:
    tactics: list[str] = []
    techniques: list[str] = []
    if not isinstance(tags, list):
        return tactics, techniques
    for tag in tags:
        text = str(tag).strip().lower()
        if text in _TACTIC and _TACTIC[text] not in tactics:
            tactics.append(_TACTIC[text])
        elif text.startswith("attack.t") and len(text) > 8:
            technique = text.split(".", 1)[1].upper()
            if technique not in techniques:
                techniques.append(technique)
    return tactics, techniques


def _logsource_sql(logsource: object) -> tuple[str, list[Any]]:
    if not isinstance(logsource, dict):
        return "", []
    clauses: list[str] = []
    params: list[Any] = []
    product = logsource.get("product")
    service = logsource.get("service")
    category = logsource.get("category")
    if product:
        clauses.append("lower(log_product) = ?")
        params.append(str(product).lower())
    if service:
        clauses.append("lower(log_service) = ?")
        params.append(str(service).lower())
    if category:
        clauses.append("lower(event_category) = ?")
        params.append(str(category).lower())
    return " AND ".join(clauses), params


def _selection_sql(name: str, body: object) -> tuple[str, list[Any]]:
    if isinstance(body, list):
        if not body or not all(isinstance(item, str) for item in body):
            raise RuleError(f"selection {name} has an unsupported list")
        return _keywords_sql([str(item) for item in body])
    if not isinstance(body, dict) or not body:
        raise RuleError(f"selection {name} must be a mapping or keyword list")
    parts: list[str] = []
    params: list[Any] = []
    for key, value in body.items():
        sql, bound = _field_sql(str(key), value)
        parts.append(sql)
        params.extend(bound)
    return " AND ".join(f"({part})" for part in parts), params


def _keywords_sql(words: list[str]) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    for word in words:
        pattern = _like(word, "contains")
        per_column = " OR ".join(f"{column} ILIKE ? ESCAPE '\\'" for column in KEYWORD_COLUMNS)
        clauses.append(f"({per_column})")
        params.extend([pattern] * len(KEYWORD_COLUMNS))
    if len(clauses) == 1:
        return clauses[0], params
    return "(" + " OR ".join(clauses) + ")", params


def _field_sql(key: str, value: object) -> tuple[str, list[Any]]:
    field_name, modifiers = _split_field(key)
    column = FIELD_MAP.get(field_name)
    if column is None:
        raise RuleError(f"unknown field {field_name}")
    match = "equals"
    for name in ("contains", "startswith", "endswith", "re", "cidr", "gt", "gte", "lt", "lte"):
        if name in modifiers:
            match = name
    require_all = "all" in modifiers
    values = value if isinstance(value, list) else [value]
    if not values:
        raise RuleError(f"field {key} has no values")
    joiner = " AND " if require_all else " OR "
    parts: list[str] = []
    params: list[Any] = []
    for item in values:
        sql, bound = _predicate(column, match, item)
        parts.append(sql)
        params.extend(bound)
    return joiner.join(parts), params


def _split_field(key: str) -> tuple[str, set[str]]:
    parts = [part.strip() for part in key.split("|") if part.strip()]
    if not parts:
        raise RuleError("empty field name")
    return parts[0], {part.lower() for part in parts[1:]}


def _predicate(column: str, match: str, value: object) -> tuple[str, list[Any]]:
    if match == "re":
        pattern = str(value)
        if not pattern.startswith("(?i)"):
            pattern = "(?i)" + pattern
        _compile_regex(pattern)
        return f"regexp_matches(coalesce({column}, ''), ?)", [pattern]
    if match == "cidr":
        # A malformed address does not match and does not fail the query, and the match
        # needs no DuckDB extension download.
        return network_predicate(column, _cidr_network(str(value))), []
    if match in {"gt", "gte", "lt", "lte"}:
        op = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[match]
        number = _number(value)
        if column in INT_COLUMNS:
            return f"{column} {op} ?", [number]
        return f"try_cast({column} AS DOUBLE) {op} ?", [number]
    if match in {"contains", "startswith", "endswith"}:
        return f"coalesce({column}, '') ILIKE ? ESCAPE '\\'", [_like(str(value), match)]
    if column in INT_COLUMNS:
        return f"{column} = ?", [_number(value)]
    return f"lower(coalesce({column}, '')) = lower(?)", [str(value)]


def _like(value: str, mode: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    if mode == "contains":
        return f"%{escaped}%"
    if mode == "startswith":
        return f"{escaped}%"
    if mode == "endswith":
        return f"%{escaped}"
    return escaped


def _number(value: object) -> float:
    if isinstance(value, bool) or value is None:
        raise RuleError(f"not a number: {value!r}")
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except ValueError as exc:
        raise RuleError(f"not a number: {value!r}") from exc


def _cidr_network(cidr: str) -> str:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise RuleError(f"bad cidr {cidr}") from exc
    return str(network)


def _compile_regex(pattern: str) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise RuleError(f"bad regex: {exc}") from exc


def _parse_condition(condition: str, names: list[str]) -> object:
    tokens = _tokenize(condition)
    parser = _Parser(tokens, names)
    tree = parser.parse_or()
    if parser.peek() is not None:
        raise RuleError(f"trailing token {parser.peek()}")
    return tree


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    while index < len(condition):
        char = condition[index]
        if char.isspace():
            index += 1
            continue
        if char in "()":
            tokens.append(char)
            index += 1
            continue
        end = index + 1
        while end < len(condition) and not condition[end].isspace() and condition[end] not in "()":
            end += 1
        tokens.append(condition[index:end])
        index = end
    if not tokens:
        raise RuleError("empty condition")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]) -> None:
        self.tokens = tokens
        self.names = names
        self.index = 0

    def peek(self) -> str | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def pop(self) -> str:
        token = self.peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        self.index += 1
        return token

    def parse_or(self) -> object:
        node = self.parse_and()
        items = [node]
        while self.peek() and self.peek().lower() == "or":  # type: ignore[union-attr]
            self.pop()
            items.append(self.parse_and())
        return items[0] if len(items) == 1 else _Or(items)

    def parse_and(self) -> object:
        node = self.parse_factor()
        items = [node]
        while self.peek() and self.peek().lower() == "and":  # type: ignore[union-attr]
            self.pop()
            items.append(self.parse_factor())
        return items[0] if len(items) == 1 else _And(items)

    def parse_factor(self) -> object:
        token = self.pop()
        lowered = token.lower()
        if token == "(":
            inner = self.parse_or()
            if self.pop() != ")":
                raise RuleError("expected )")
            return inner
        if lowered == "not":
            return _Not(self.parse_factor())
        if lowered in {"1", "all"}:
            if self.pop().lower() != "of":
                raise RuleError("expected of")
            pattern = self.pop()
            matched = _expand(pattern, self.names)
            if not matched:
                raise RuleError(f"no selections match {pattern}")
            nodes: list[object] = [_Name(name) for name in matched]
            return _Or(nodes) if lowered == "1" else _And(nodes)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            raise RuleError(f"bad token {token}")
        if token not in self.names:
            raise RuleError(f"unknown selection {token}")
        return _Name(token)


def _expand(pattern: str, names: list[str]) -> list[str]:
    if pattern.lower() == "them":
        return list(names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [name for name in names if name.startswith(prefix)]
    if pattern in names:
        return [pattern]
    return []


def _emit(node: object, fragments: dict[str, tuple[str, list[Any]]]) -> tuple[str, list[Any]]:
    if isinstance(node, _Name):
        sql, params = fragments[node.name]
        return f"({sql})", list(params)
    if isinstance(node, _Not):
        sql, params = _emit(node.item, fragments)
        return f"NOT ({sql})", params
    if isinstance(node, _And):
        return _join(" AND ", node.items, fragments)
    if isinstance(node, _Or):
        return _join(" OR ", node.items, fragments)
    raise RuleError("bad condition tree")


def _join(op: str, items: list[object], fragments: dict[str, tuple[str, list[Any]]]) -> tuple[str, list[Any]]:
    parts: list[str] = []
    params: list[Any] = []
    for item in items:
        sql, bound = _emit(item, fragments)
        parts.append(sql)
        params.extend(bound)
    return "(" + op.join(parts) + ")", params
