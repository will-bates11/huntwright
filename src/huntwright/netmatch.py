"""Address-in-network matching in plain SQL.

The cidr Sigma modifier used to cast to DuckDB's INET type, which loads the inet extension
and downloads it on first use. That fails on air-gapped analyst machines. These macros parse
addresses with core string and list functions instead, so no extension is ever needed.

Addresses come from untrusted log fields. Every macro returns NULL for anything that is not
a well formed address, so one bad row never aborts a detection query.
"""

from __future__ import annotations

import ipaddress

import duckdb

_OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = rf"({_OCTET}\.){{3}}{_OCTET}"

# ::ffff:0:0/96 holds IPv4 addresses as dual-stack servers log them.
_MAPPED_LOW = 0xFFFF_0000_0000
_MAPPED_HIGH = 0xFFFF_FFFF_FFFF

# DuckDB expands a macro argument at every place the body uses it, so nested macros grow
# multiplicatively and a query naming the parser a few times took seconds just to plan.
# list_transform([value], lambda x: ...)[1] binds a value once, like a "let", which keeps
# each macro's expansion linear in its input.
MACROS = (
    f"""
    CREATE OR REPLACE TEMP MACRO hw_ipv4_int(s) AS
    CASE WHEN regexp_full_match(s, '{_IPV4}') THEN
        split_part(s, '.', 1)::UBIGINT * 16777216
        + split_part(s, '.', 2)::UBIGINT * 65536
        + split_part(s, '.', 3)::UBIGINT * 256
        + split_part(s, '.', 4)::UBIGINT
    END
    """,
    # Lower case, drop a zone id, and turn a dotted IPv4 tail into two hex groups.
    f"""
    CREATE OR REPLACE TEMP MACRO hw_ipv6_hex(v) AS
    list_transform([v], lambda hx: CASE WHEN regexp_full_match(hx, '.*:{_IPV4}') THEN
        regexp_extract(hx, '^(.*:)', 1)
        || list_transform([hw_ipv4_int(regexp_extract(hx, '([^:]*)$', 1))],
            lambda n4: printf('%x:%x', n4 // 65536, n4 % 65536))[1]
    ELSE hx END)[1]
    """,
    """
    CREATE OR REPLACE TEMP MACRO hw_ipv6_split(head, tail) AS
    list_transform([[
        CASE WHEN head = '' THEN []::VARCHAR[] ELSE string_split(head, ':') END,
        CASE WHEN tail = '' THEN []::VARCHAR[] ELSE string_split(tail, ':') END
    ]], lambda sp: sp[1] || ['0' for x in range(8 - len(sp[1]) - len(sp[2]))] || sp[2])[1]
    """,
    # "::" must stand for at least one group, so a compressed form has at most 7 written.
    """
    CREATE OR REPLACE TEMP MACRO hw_ipv6_groups(h) AS
    list_transform([h], lambda gh: CASE
        WHEN NOT regexp_full_match(gh, '[0-9a-f:]{2,39}') THEN NULL
        WHEN contains(gh, ':::') OR gh LIKE '%::%::%' THEN NULL
        WHEN contains(gh, '::') THEN
            list_transform([hw_ipv6_split(string_split(gh, '::')[1], string_split(gh, '::')[2])],
                lambda gs: CASE WHEN len(regexp_extract_all(gh, '[0-9a-f]+')) <= 7 AND len(gs) = 8
                    THEN gs END)[1]
        ELSE string_split(gh, ':')
    END)[1]
    """,
    """
    CREATE OR REPLACE TEMP MACRO hw_ipv6_value(g) AS
    list_transform([g], lambda gv: CASE WHEN len(gv) = 8
        AND list_bool_and(list_transform(gv, lambda x: regexp_full_match(x, '[0-9a-f]{1,4}')))
    THEN list_reduce(
        list_transform(gv, lambda x, i: try_cast('0x' || x AS UHUGEINT) << (16 * (8 - i))::UHUGEINT),
        lambda a, b: a | b)
    END)[1]
    """,
    """
    CREATE OR REPLACE TEMP MACRO hw_ipv6_int(s) AS
    CASE WHEN contains(s, ':') THEN
        hw_ipv6_value(hw_ipv6_groups(hw_ipv6_hex(regexp_replace(lower(trim(s)), '%[^%]+$', ''))))
    END
    """,
    f"""
    CREATE OR REPLACE TEMP MACRO hw_ipv4_unmap(v6) AS
    list_transform([v6], lambda um: CASE WHEN um BETWEEN {_MAPPED_LOW} AND {_MAPPED_HIGH}
        THEN (um - {_MAPPED_LOW})::UBIGINT END)[1]
    """,
    """
    CREATE OR REPLACE TEMP MACRO hw_ipv4_value(s) AS
    coalesce(hw_ipv4_int(trim(s)), hw_ipv4_unmap(hw_ipv6_int(s)))
    """,
)


def register(con: duckdb.DuckDBPyConnection) -> None:
    for macro in MACROS:
        con.execute(macro)


MAX_NETWORKS = 1024


def networks_predicate(column: str, cidrs: list[str]) -> str:
    """SQL that is true when column holds an address inside any of cidrs, false otherwise.

    The address is parsed once per row and then compared with every range. Writing one
    network_predicate per network repeats the whole parse in the expression for each
    network, and rules that list dozens of private ranges under "not" grew large enough
    to exhaust memory. A missing or malformed address is false, as in network_predicate.
    """
    if not cidrs:
        raise ValueError("no networks")
    if len(cidrs) > MAX_NETWORKS:
        raise ValueError(f"more than {MAX_NETWORKS} networks")
    v4: list[tuple[int, int]] = []
    v6: list[tuple[int, int]] = []
    for cidr in cidrs:
        network = ipaddress.ip_network(cidr, strict=False)
        bounds = (int(network.network_address), int(network.broadcast_address))
        (v4 if network.version == 4 else v6).append(bounds)
    parts: list[str] = []
    if v4:
        ranges = ", ".join(f"[{low}, {high}]" for low, high in sorted(set(v4)))
        parts.append(
            f"list_transform([hw_ipv4_value({column})], lambda v: "
            f"list_bool_or(list_transform([{ranges}]::UBIGINT[][], "
            f"lambda r: v BETWEEN r[1] AND r[2])))[1]"
        )
    if v6:
        ranges = ", ".join(f"[CAST('{low}' AS UHUGEINT), CAST('{high}' AS UHUGEINT)]" for low, high in sorted(set(v6)))
        parts.append(
            f"list_transform([hw_ipv6_int({column})], lambda v: "
            f"list_bool_or(list_transform([{ranges}], lambda r: v BETWEEN r[1] AND r[2])))[1]"
        )
    return "coalesce(" + " OR ".join(f"coalesce({part}, false)" for part in parts) + ", false)"


def network_predicate(column: str, cidr: str) -> str:
    """SQL that is true when column holds an address inside cidr, and false otherwise.

    A missing or malformed address is false rather than NULL, the same as the string
    matchers, so a cidr filter used under "not" keeps rows that have no address.

    The bounds are integers computed here, never text from the rule, so they are safe to
    inline. Inlining also avoids binding 128-bit values through the Python driver. An IPv4
    network also matches the same address written in IPv4-mapped IPv6 form.
    """
    network = ipaddress.ip_network(cidr, strict=False)
    low = int(network.network_address)
    high = int(network.broadcast_address)
    if network.version == 4:
        return f"coalesce(hw_ipv4_value({column}) BETWEEN {low} AND {high}, false)"
    return f"coalesce(hw_ipv6_int({column}) BETWEEN CAST('{low}' AS UHUGEINT) AND CAST('{high}' AS UHUGEINT), false)"
