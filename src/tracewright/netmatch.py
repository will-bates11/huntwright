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

MACROS = (
    f"""
    CREATE OR REPLACE TEMP MACRO tw_ipv4_int(s) AS
    CASE WHEN regexp_full_match(s, '{_IPV4}') THEN
        split_part(s, '.', 1)::UBIGINT * 16777216
        + split_part(s, '.', 2)::UBIGINT * 65536
        + split_part(s, '.', 3)::UBIGINT * 256
        + split_part(s, '.', 4)::UBIGINT
    END
    """,
    # Lower case, drop a zone id, and turn a dotted IPv4 tail into two hex groups.
    f"""
    CREATE OR REPLACE TEMP MACRO tw_ipv6_hex(v) AS
    CASE WHEN regexp_full_match(v, '.*:{_IPV4}') THEN
        regexp_extract(v, '^(.*:)', 1)
        || printf('%x:%x',
            tw_ipv4_int(regexp_extract(v, '([^:]*)$', 1)) // 65536,
            tw_ipv4_int(regexp_extract(v, '([^:]*)$', 1)) % 65536)
    ELSE v END
    """,
    """
    CREATE OR REPLACE TEMP MACRO tw_ipv6_split(head, tail) AS
    CASE WHEN head = '' THEN []::VARCHAR[] ELSE string_split(head, ':') END
    || ['0' for x in range(
        8
        - len(CASE WHEN head = '' THEN []::VARCHAR[] ELSE string_split(head, ':') END)
        - len(CASE WHEN tail = '' THEN []::VARCHAR[] ELSE string_split(tail, ':') END))]
    || CASE WHEN tail = '' THEN []::VARCHAR[] ELSE string_split(tail, ':') END
    """,
    # "::" must stand for at least one group, so a compressed form has at most 7 written.
    """
    CREATE OR REPLACE TEMP MACRO tw_ipv6_groups(h) AS
    CASE
        WHEN NOT regexp_full_match(h, '[0-9a-f:]{2,39}') THEN NULL
        WHEN contains(h, ':::') OR h LIKE '%::%::%' THEN NULL
        WHEN contains(h, '::') THEN
            CASE WHEN len(regexp_extract_all(h, '[0-9a-f]+')) <= 7
                AND len(tw_ipv6_split(string_split(h, '::')[1], string_split(h, '::')[2])) = 8
                THEN tw_ipv6_split(string_split(h, '::')[1], string_split(h, '::')[2])
            END
        ELSE string_split(h, ':')
    END
    """,
    """
    CREATE OR REPLACE TEMP MACRO tw_ipv6_value(g) AS
    CASE WHEN len(g) = 8
        AND list_bool_and(list_transform(g, lambda x: regexp_full_match(x, '[0-9a-f]{1,4}')))
    THEN list_reduce(
        list_transform(g, lambda x, i: try_cast('0x' || x AS UHUGEINT) << (16 * (8 - i))::UHUGEINT),
        lambda a, b: a | b)
    END
    """,
    """
    CREATE OR REPLACE TEMP MACRO tw_ipv6_int(s) AS
    CASE WHEN contains(s, ':') THEN
        tw_ipv6_value(tw_ipv6_groups(tw_ipv6_hex(regexp_replace(lower(trim(s)), '%[^%]+$', ''))))
    END
    """,
    f"""
    CREATE OR REPLACE TEMP MACRO tw_ipv4_unmap(v6) AS
    CASE WHEN v6 BETWEEN {_MAPPED_LOW} AND {_MAPPED_HIGH} THEN (v6 - {_MAPPED_LOW})::UBIGINT END
    """,
    """
    CREATE OR REPLACE TEMP MACRO tw_ipv4_value(s) AS
    coalesce(tw_ipv4_int(trim(s)), tw_ipv4_unmap(tw_ipv6_int(s)))
    """,
)


def register(con: duckdb.DuckDBPyConnection) -> None:
    for macro in MACROS:
        con.execute(macro)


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
        return f"coalesce(tw_ipv4_value({column}) BETWEEN {low} AND {high}, false)"
    return f"coalesce(tw_ipv6_int({column}) BETWEEN CAST('{low}' AS UHUGEINT) AND CAST('{high}' AS UHUGEINT), false)"
