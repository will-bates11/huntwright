"""Evaluate Sigma correlation rules over a case.

Each referenced rule's matches are read with their group-by values, then a window of the
correlation's timespan slides over them in time order, one window per group. The
condition is checked at every match, against the window that ends there, so a burst is
found wherever it starts, not only when it falls inside one fixed bucket. Windows that
fire and overlap within a group become one finding.

A rule a correlation refers to may itself be a correlation. Each time the inner one fires
counts as one match of it, at the time it fired, for the outer one.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from tracewright.detect.sigma import CompiledRule, Correlation, CorrelationMember
from tracewright.store import CaseStore

# Matches read for one referenced rule. Past this the correlation is reported as failed
# rather than evaluated on a silent sample.
HIT_LIMIT = 200_000
# Firings kept for one correlation, merged or not.
FIRING_LIMIT = 20_000
# Event ids kept on one finding.
MAX_EVIDENCE_IDS = 8


class CorrelationError(Exception):
    pass


@dataclass
class Firing:
    group: tuple[str, ...]
    start: datetime
    end: datetime
    # Position of the first and last match in the group's own order, so a merged finding
    # can say how many matches it spans without keeping all their ids.
    first_seq: int
    last_seq: int
    metric: float
    ids: list[str] = field(default_factory=list)


@dataclass
class _Hit:
    time: datetime
    member: int
    group: tuple[str, ...]
    value: str | None
    ids: tuple[str, ...]


@dataclass
class _Entry:
    time: datetime
    seq: int
    member: int
    value: str | None
    ids: tuple[str, ...]


@dataclass
class _Chain:
    start: datetime
    seq: int
    ids: tuple[str, ...]


@dataclass
class _GroupState:
    window: deque[_Entry] = field(default_factory=deque)
    seq: int = 0
    members: Counter[int] = field(default_factory=Counter)
    values: Counter[str] = field(default_factory=Counter)
    total: float = 0.0
    numbers: int = 0
    # For value_min and value_max: (seq, number) pairs whose numbers only rise (min) or
    # only fall (max) from front to back, so the front is the window's extreme.
    extremes: deque[tuple[int, float]] = field(default_factory=deque)
    # For temporal_ordered: the latest-starting chain that has reached each rule.
    chains: dict[int, _Chain] = field(default_factory=dict)
    open: Firing | None = None


def evaluate(store: CaseStore, rule: CompiledRule) -> list[Firing]:
    """Findings for a correlation rule, merged per group, oldest first."""
    if rule.correlation is None:
        raise CorrelationError("not a correlation rule")
    return _evaluate(store, rule.correlation)


def _evaluate(store: CaseStore, correlation: Correlation) -> list[Firing]:
    hits: list[_Hit] = []
    for position, member in enumerate(correlation.members):
        hits.extend(_member_hits(store, position, member))
    hits.sort(key=lambda hit: (hit.time, hit.member))
    span = timedelta(seconds=correlation.seconds)
    states: dict[tuple[str, ...], _GroupState] = {}
    found: list[Firing] = []
    for hit in hits:
        state = states.setdefault(hit.group, _GroupState())
        firing = _step(correlation, state, hit, span)
        if firing is None:
            continue
        current = state.open
        if current is not None and firing.start <= current.end:
            current.end = max(current.end, firing.end)
            current.last_seq = max(current.last_seq, firing.last_seq)
            current.metric = max(current.metric, firing.metric)
            for event_id in firing.ids:
                if len(current.ids) >= MAX_EVIDENCE_IDS:
                    break
                if event_id not in current.ids:
                    current.ids.append(event_id)
            continue
        if len(found) >= FIRING_LIMIT:
            break
        state.open = firing
        found.append(firing)
    found.sort(key=lambda item: (item.start, item.group))
    return found


def _member_hits(store: CaseStore, position: int, member: CorrelationMember) -> list[_Hit]:
    rule = member.rule
    if rule.correlation is not None:
        return [
            _Hit(
                time=firing.end,
                member=position,
                group=tuple(firing.group[index] for index in member.group_index),
                value=None,
                ids=tuple(firing.ids),
            )
            for firing in _evaluate(store, rule.correlation)
        ]
    groups = [f"CAST({sql} AS VARCHAR)" for sql in member.group_sql]
    value = f"CAST({member.value_sql} AS VARCHAR)" if member.value_sql else "NULL"
    # A match with no value for a group-by field belongs to no group.
    present = "".join(f" AND coalesce({sql}, '') <> ''" for sql in groups)
    columns = ", ".join(["event_time", *groups, value, "event_id"])
    sql = f"""
        SELECT {columns}
        FROM events_deduped
        WHERE ({rule.where_sql}) AND event_time IS NOT NULL{present}
        ORDER BY event_time
        LIMIT {HIT_LIMIT + 1}
    """
    try:
        rows = store.execute(sql, rule.params).fetchall()
    except Exception as exc:
        raise CorrelationError(f"rule {rule.title[:80]}: {type(exc).__name__}") from exc
    if len(rows) > HIT_LIMIT:
        raise CorrelationError(f"rule {rule.title[:80]} matched more than {HIT_LIMIT} events")
    width = len(groups)
    hits = []
    for row in rows:
        moment = _as_datetime(row[0])
        if moment is None:
            continue
        hits.append(
            _Hit(
                time=moment,
                member=position,
                group=tuple(str(item) for item in row[1 : 1 + width]),
                value=None if row[1 + width] is None else str(row[1 + width]),
                ids=(str(row[2 + width]),),
            )
        )
    return hits


def _step(correlation: Correlation, state: _GroupState, hit: _Hit, span: timedelta) -> Firing | None:
    state.seq += 1
    entry = _Entry(hit.time, state.seq, hit.member, hit.value, hit.ids)
    state.window.append(entry)
    _count_in(correlation.kind, state, entry)
    while state.window and hit.time - state.window[0].time > span:
        _count_out(correlation.kind, state, state.window.popleft())
    if correlation.kind == "temporal_ordered":
        return _ordered_step(correlation, state, entry, span, hit.group)
    metric = _metric(correlation.kind, state, entry)
    if metric is None or not all(_holds(op, metric, threshold) for op, threshold in correlation.condition):
        return None
    if correlation.kind == "value_percentile":
        # The finding is the rare event itself, not the window it was measured against.
        return Firing(hit.group, entry.time, entry.time, entry.seq, entry.seq, metric, list(entry.ids))
    first = state.window[0]
    ids: list[str] = []
    for item in state.window:
        for event_id in item.ids:
            if len(ids) < MAX_EVIDENCE_IDS and event_id not in ids:
                ids.append(event_id)
    return Firing(hit.group, first.time, hit.time, first.seq, entry.seq, metric, ids)


def _ordered_step(
    correlation: Correlation, state: _GroupState, entry: _Entry, span: timedelta, group: tuple[str, ...]
) -> Firing | None:
    # A chain is kept per rule reached, and only the one that started latest: it is the
    # one most likely to finish inside the timespan.
    for position in list(state.chains):
        if entry.time - state.chains[position].start > span:
            del state.chains[position]
    if entry.member == 0:
        state.chains[0] = _Chain(entry.time, entry.seq, entry.ids)
        return None
    before = state.chains.get(entry.member - 1)
    if before is None:
        return None
    candidate = _Chain(before.start, before.seq, (*before.ids, *entry.ids))
    held = state.chains.get(entry.member)
    if held is None or candidate.start >= held.start:
        state.chains[entry.member] = candidate
    if entry.member != len(correlation.members) - 1:
        return None
    return Firing(
        group=group,
        start=candidate.start,
        end=entry.time,
        first_seq=candidate.seq,
        last_seq=entry.seq,
        metric=float(len(correlation.members)),
        ids=list(dict.fromkeys(candidate.ids))[:MAX_EVIDENCE_IDS],
    )


def _count_in(kind: str, state: _GroupState, entry: _Entry) -> None:
    state.members[entry.member] += 1
    if kind in {"value_count", "value_percentile"} and entry.value not in (None, ""):
        state.values[str(entry.value)] += 1
        state.numbers += 1
    elif kind in {"value_sum", "value_avg"}:
        number = _as_number(entry.value)
        if number is not None:
            state.total += number
            state.numbers += 1
    elif kind in {"value_min", "value_max"}:
        number = _as_number(entry.value)
        if number is not None:
            smaller = kind == "value_min"
            while state.extremes and (state.extremes[-1][1] >= number if smaller else state.extremes[-1][1] <= number):
                state.extremes.pop()
            state.extremes.append((entry.seq, number))


def _count_out(kind: str, state: _GroupState, entry: _Entry) -> None:
    state.members[entry.member] -= 1
    if state.members[entry.member] <= 0:
        del state.members[entry.member]
    if kind in {"value_count", "value_percentile"} and entry.value not in (None, ""):
        key = str(entry.value)
        state.values[key] -= 1
        state.numbers -= 1
        if state.values[key] <= 0:
            del state.values[key]
    elif kind in {"value_sum", "value_avg"}:
        number = _as_number(entry.value)
        if number is not None:
            state.total -= number
            state.numbers -= 1
    elif kind in {"value_min", "value_max"}:
        if state.extremes and state.extremes[0][0] == entry.seq:
            state.extremes.popleft()


def _metric(kind: str, state: _GroupState, entry: _Entry) -> float | None:
    if kind == "event_count":
        return float(len(state.window))
    if kind == "value_count":
        return float(len(state.values))
    if kind == "value_sum":
        return state.total if state.numbers else None
    if kind == "value_avg":
        return state.total / state.numbers if state.numbers else None
    if kind in {"value_min", "value_max"}:
        return state.extremes[0][1] if state.extremes else None
    if kind == "value_percentile":
        # The share, in percent, of the window's values that equal this event's value.
        if entry.value in (None, "") or not state.numbers:
            return None
        return 100.0 * state.values[str(entry.value)] / state.numbers
    if kind == "temporal":
        return float(len(state.members))
    raise CorrelationError(f"unknown correlation type {kind}")


def _holds(op: str, metric: float, threshold: float) -> bool:
    if op == "gt":
        return metric > threshold
    if op == "gte":
        return metric >= threshold
    if op == "lt":
        return metric < threshold
    if op == "lte":
        return metric <= threshold
    if op == "eq":
        return metric == threshold
    if op == "neq":
        return metric != threshold
    raise CorrelationError(f"unknown condition operator {op}")


def _as_number(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        number = float(value)
    except ValueError:
        return None
    return number if math.isfinite(number) else None


def _as_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return None
    return None
