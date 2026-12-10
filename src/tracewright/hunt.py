"""Read-only hunt queries against a case.

The statement is checked before DuckDB sees it. Quoted text is removed first so a
search for the word "delete" inside a string is not treated as a write.
"""

from __future__ import annotations

import re
from typing import Any

from tracewright.redact import redact_text
from tracewright.store import CaseStore

_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|copy|attach|detach|create|pragma|install|load|"
    r"export|import|call|truncate|grant|revoke|vacuum|checkpoint|begin|commit|rollback)\b",
    re.IGNORECASE,
)
_DANGEROUS_CALL = re.compile(
    r"\b(read_json|read_json_auto|read_ndjson|read_ndjson_objects|read_csv|read_csv_auto|"
    r"read_parquet|read_blob|read_text|glob|httpfs|getenv|parquet_scan|iceberg_scan)\s*\(",
    re.IGNORECASE,
)


class HuntError(ValueError):
    pass


def run_hunt(store: CaseStore, sql: str, limit: int = 100) -> dict[str, Any]:
    statement = _validate(sql)
    bounded = limit if 1 <= limit <= 1000 else 100
    wrapped = f"SELECT * FROM ({statement}) AS hunt_query LIMIT {bounded}"
    cursor = store.execute(wrapped)
    description = cursor.description or []
    columns = [item[0] for item in description]
    rows = []
    for raw in cursor.fetchall():
        row = []
        for value in raw:
            if isinstance(value, str):
                row.append(redact_text(value).text)
            else:
                row.append(value if not hasattr(value, "isoformat") else value.isoformat() + "Z")
        rows.append(row)
    return {"columns": columns, "rows": rows, "truncated": len(rows) >= bounded}


def _validate(sql: str) -> str:
    text = sql.strip().rstrip(";").strip()
    if not text:
        raise HuntError("empty query")
    if ";" in text:
        raise HuntError("only one statement is allowed")
    stripped = _strip_literals_and_comments(text)
    if not re.match(r"(?is)^(select|with)\b", stripped):
        raise HuntError("only SELECT or WITH queries are allowed")
    if _FORBIDDEN.search(stripped):
        raise HuntError("query contains a statement that is not allowed")
    if _DANGEROUS_CALL.search(stripped):
        raise HuntError("query uses a function that can read outside the case")
    return text


def _strip_literals_and_comments(sql: str) -> str:
    out: list[str] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        nxt = sql[index + 1] if index + 1 < length else ""
        if char == "-" and nxt == "-":
            index += 2
            while index < length and sql[index] not in "\n":
                index += 1
            continue
        if char == "/" and nxt == "*":
            index += 2
            while index + 1 < length and not (sql[index] == "*" and sql[index + 1] == "/"):
                index += 1
            index += 2
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            while index < length:
                if sql[index] == quote:
                    if index + 1 < length and sql[index + 1] == quote:
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            out.append(" ")
            continue
        out.append(char)
        index += 1
    return "".join(out)
