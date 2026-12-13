from __future__ import annotations

import ipaddress
import random
from pathlib import Path

import duckdb
import pytest
import yaml

from tracewright import netmatch
from tracewright.detect.sigma import compile_rule
from tracewright.store import CaseStore


@pytest.fixture()
def con() -> duckdb.DuckDBPyConnection:
    connection = duckdb.connect()
    # Prove no extension is needed: refuse to load or download any.
    connection.execute("SET autoinstall_known_extensions = false")
    connection.execute("SET autoload_known_extensions = false")
    netmatch.register(connection)
    return connection


def _expected(text: str) -> tuple[int | None, int | None]:
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None, None
    if address.version == 4:
        return int(address), None
    mapped = address.ipv4_mapped
    return (int(mapped) if mapped is not None else None), int(address)


def _values(con: duckdb.DuckDBPyConnection, text: str | None) -> tuple[object, object]:
    row = con.execute("SELECT tw_ipv4_value($1), tw_ipv6_int($1)", [text]).fetchone()
    assert row is not None
    return row[0], row[1]


@pytest.mark.parametrize(
    "text",
    [
        "203.0.113.9",
        " 203.0.113.9 ",
        "::",
        "::1",
        "1::",
        "fd00::1",
        "FD00::ABCD",
        "fd00::1%eth0",
        "1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:1.2.3.4",
        "::ffff:10.0.0.1",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ],
)
def test_valid_addresses_parse_like_python(con: duckdb.DuckDBPyConnection, text: str) -> None:
    assert _values(con, text) == _expected(text)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "junk",
        "256.1.1.1",
        "01.2.3.4",
        "1.2.3.4/32",
        "1.2.3",
        "1::2::3",
        ":::1",
        ":1::2",
        "1::2:",
        "1:2:3:4:5:6:7:8::",
        "1:2:3:4:5:6:7::8",
        "1:2:3:4:5:6:7:1.2.3.4",
        "12345::1",
        "gggg::1",
        "fd00::1%",
        "fd00::1%a%b",
        "a" * 80 + "::1",
        "1.2.3.4'; DROP TABLE events; --",
    ],
)
def test_malformed_addresses_are_null(con: duckdb.DuckDBPyConnection, text: str) -> None:
    assert _values(con, text) == (None, None)


def test_null_address_is_null(con: duckdb.DuckDBPyConnection) -> None:
    assert _values(con, None) == (None, None)


def test_random_addresses_match_python(con: duckdb.DuckDBPyConnection) -> None:
    rng = random.Random(7)
    texts: list[str] = []
    for _ in range(3000):
        roll = rng.random()
        if roll < 0.3:
            texts.append(str(ipaddress.IPv4Address(rng.getrandbits(32))))
        elif roll < 0.6:
            address = ipaddress.IPv6Address(rng.getrandbits(128))
            texts.append(rng.choice([address.compressed, address.exploded]))
        elif roll < 0.7:
            texts.append("::ffff:" + str(ipaddress.IPv4Address(rng.getrandbits(32))))
        else:
            alphabet = "0123456789abcdef:.%"
            texts.append("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 20))))
    con.execute("CREATE TABLE t (s VARCHAR)")
    con.executemany("INSERT INTO t VALUES (?)", [[text] for text in texts])
    rows = con.execute("SELECT s, tw_ipv4_value(s), tw_ipv6_int(s) FROM t").fetchall()
    mismatches = [row for row in rows if (row[1], row[2]) != _expected(row[0])]
    assert mismatches == []


@pytest.mark.parametrize(
    ("network", "inside", "outside"),
    [
        ("203.0.113.0/24", ["203.0.113.0", "203.0.113.255", "::ffff:203.0.113.7"], ["203.0.114.0"]),
        ("10.0.0.0/8", ["10.255.255.255"], ["11.0.0.0", "fd00::1", "junk", ""]),
        ("0.0.0.0/0", ["1.2.3.4"], ["::1"]),
        ("fd00::/64", ["fd00::1", "FD00::0:0:0:FFFF"], ["fd00:0:0:1::", "203.0.113.9"]),
        ("::/0", ["::1", "::ffff:1.2.3.4"], ["1.2.3.4"]),
        ("2001:db8::1/128", ["2001:db8::1"], ["2001:db8::2"]),
    ],
)
def test_network_predicate_bounds(
    con: duckdb.DuckDBPyConnection, network: str, inside: list[str], outside: list[str]
) -> None:
    sql = f"SELECT {netmatch.network_predicate('$1', network)}"
    for text in inside:
        assert con.execute(sql, [text]).fetchone() == (True,), text
    for text in outside:
        assert con.execute(sql, [text]).fetchone() == (False,), text


def test_cidr_rule_runs_without_extensions(tmp_path: Path) -> None:
    rule = compile_rule(
        {
            "title": "net",
            "detection": {
                "selection": {"source.ip|cidr": ["203.0.113.0/24", "fd00::/64"]},
                "condition": "selection",
            },
        }
    )
    store = CaseStore(tmp_path / "case.duckdb")
    store.execute("SET autoinstall_known_extensions = false")
    store.execute("SET autoload_known_extensions = false")
    store.execute(
        """
        INSERT INTO events (event_id, content_hash, event_time, source_ip) VALUES
        ('1', 'h1', TIMESTAMP '2026-12-06 18:46:01', '203.0.113.9'),
        ('2', 'h2', TIMESTAMP '2026-12-06 18:46:02', 'fd00::5'),
        ('3', 'h3', TIMESTAMP '2026-12-06 18:46:03', '198.51.100.9'),
        ('4', 'h4', TIMESTAMP '2026-12-06 18:46:04', 'not an address'),
        ('5', 'h5', TIMESTAMP '2026-12-06 18:46:05', NULL)
        """
    )
    store.rebuild_deduped(force=True)
    rows = store.execute(
        f"SELECT event_id FROM events_deduped WHERE {rule.where_sql} ORDER BY event_id",
        rule.params,
    ).fetchall()
    store.close()
    assert [row[0] for row in rows] == ["1", "2"]


def test_cidr_filter_under_not_keeps_rows_without_an_address(tmp_path: Path) -> None:
    rule = compile_rule(
        {
            "title": "external only",
            "detection": {
                "selection": {"event.action": "login"},
                "internal": {"source.ip|cidr": "10.0.0.0/8"},
                "condition": "selection and not internal",
            },
        }
    )
    store = CaseStore(tmp_path / "case.duckdb")
    store.execute(
        """
        INSERT INTO events (event_id, content_hash, event_time, source_ip, event_action) VALUES
        ('1', 'h1', TIMESTAMP '2026-12-06 18:46:01', '10.1.2.3', 'login'),
        ('2', 'h2', TIMESTAMP '2026-12-06 18:46:02', '203.0.113.9', 'login'),
        ('3', 'h3', TIMESTAMP '2026-12-06 18:46:03', NULL, 'login'),
        ('4', 'h4', TIMESTAMP '2026-12-06 18:46:04', 'garbage', 'login')
        """
    )
    store.rebuild_deduped(force=True)
    rows = store.execute(
        f"SELECT event_id FROM events_deduped WHERE {rule.where_sql} ORDER BY event_id",
        rule.params,
    ).fetchall()
    store.close()
    assert [row[0] for row in rows] == ["2", "3", "4"]


_MANY = [
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fe80::/10",
    "fc00::/7",
    "2620:1ec:c11::/48",
]


@pytest.mark.parametrize(
    "text",
    [
        "10.1.2.3",
        "172.31.255.255",
        "172.32.0.1",
        "8.8.8.8",
        "::ffff:192.168.1.1",
        "::1",
        "fe80::1%eth0",
        "fd12::5",
        "2620:1ec:c11::200",
        "2620:1ec:c12::1",
        "2001:db8::1",
        "not an address",
        "",
        None,
    ],
)
def test_networks_predicate_matches_any_network(con: duckdb.DuckDBPyConnection, text: str | None) -> None:
    sql = netmatch.networks_predicate("$1", _MANY)
    row = con.execute(f"SELECT {sql}", [text]).fetchone()
    assert row is not None
    expected = any(
        con.execute(f"SELECT {netmatch.network_predicate('$1', cidr)}", [text]).fetchone() == (True,) for cidr in _MANY
    )
    assert row[0] is expected


def test_networks_predicate_rejects_too_many() -> None:
    with pytest.raises(ValueError):
        netmatch.networks_predicate("x", ["10.0.0.0/8"] * (netmatch.MAX_NETWORKS + 1))


def test_many_cidr_values_stay_small(tmp_path: Path) -> None:
    # Rules that list every private range under "not" once expanded the address parser per
    # network and ran the process out of memory on real data.
    nets = "\n".join(f"            - '10.{i}.0.0/16'" for i in range(200))
    rule_path = tmp_path / "many.yml"
    rule_path.write_text(
        f"""title: Many networks
id: many-networks
status: test
level: low
logsource: {{product: windows, category: network_connection}}
detection:
    selection:
        Image|endswith: '\\\\winword.exe'
    filter:
        DestinationIp|cidr:
{nets}
    condition: selection and not filter
"""
    )
    rule = compile_rule(yaml.safe_load(rule_path.read_text()))
    assert rule.where_sql.count("tw_ipv4_value(") == 1
