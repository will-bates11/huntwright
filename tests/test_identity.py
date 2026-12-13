"""One account's Windows and Entra names join one chain; other accounts stay apart."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.correlate import build_chains
from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.identity import IdentityResolver
from tracewright.ingest.run import ingest_paths
from tracewright.models import Entity
from tracewright.store import CaseStore
from tracewright.tuning import parse_tuning

T0 = datetime(2026, 12, 7, 9, 0, 0)
TENANT = "/tenants/00000000-0000-4000-8000-000000000001/providers/Microsoft.aadiam"


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("alex", "alex"),
        ("ALEX", "alex"),
        ("CONTOSO\\alex", "alex"),
        ("alex@contoso.com", "alex"),
        ("Alex@Contoso.COM", "alex"),
        ("alex@corp.contoso.com", "alex@corp.contoso.com"),
        ("alex@partner.com", "alex@partner.com"),
        ("administrator@contoso.com", "administrator@contoso.com"),
        ("CONTOSO\\Administrator", "contoso\\administrator"),
        ("CONTOSO\\DC01$", "contoso\\dc01$"),
        ("DC01$", "dc01$"),
        ("NT AUTHORITY\\SYSTEM", "nt authority\\system"),
        ("NT AUTHORITY\\alex", "nt authority\\alex"),
        ("system:serviceaccount:kube-system:node-controller", "system:serviceaccount:kube-system:node-controller"),
        ("Alex Barnes", "alex barnes"),
    ],
)
def test_user_keys(name: str, key: str) -> None:
    assert IdentityResolver(domains=["contoso.com"]).user_key(name) == key


def test_aliases_join_names_that_differ() -> None:
    resolver = IdentityResolver(domains=["contoso.com"], aliases={"abarnes": "alex.barnes@contoso.com"})
    assert resolver.user_key("CONTOSO\\abarnes") == resolver.user_key("alex.barnes@contoso.com")
    assert resolver.user_key("abarnes@contoso.com") == "alex.barnes"
    assert resolver.user_key("barnes") == "barnes"


@dataclass
class _Alert:
    alert_id: str
    event_time: datetime
    entities: list[Entity]
    analytic_id: str = "TW-TEST-001"
    title: str = "test"
    severity: str = "high"
    end_time: datetime | None = None
    description: str = ""
    tactics: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)


def _pair(cloud_user: str) -> list[_Alert]:
    return [
        _Alert("a", T0, [Entity("user", "CONTOSO\\alex"), Entity("host", "ws01")]),
        _Alert("b", T0 + timedelta(hours=1), [Entity("user", cloud_user), Entity("ip", "203.0.113.50")]),
    ]


def test_chains_link_through_the_resolver() -> None:
    resolver = IdentityResolver(domains=["contoso.com"])

    def key(entity: Entity) -> tuple[str, str]:
        return ("user", resolver.user_key(entity.value)) if entity.type == "user" else entity.key()

    assert build_chains(_pair("alex@contoso.com")) == []
    linked = build_chains(_pair("alex@contoso.com"), link_key=key)
    assert len(linked) == 1
    assert len(linked[0]["timeline"]) == 2
    assert build_chains(_pair("alex@partner.com"), link_key=key) == []


def _signin(when: datetime, upn: str, request: str, protocol: str = "none", ip: str = "198.51.100.20") -> dict:
    return {
        "time": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z",
        "resourceId": TENANT,
        "operationName": "Sign-in activity",
        "category": "SignInLogs",
        "resultType": "0",
        "callerIpAddress": ip,
        "properties": {
            "id": request,
            "createdDateTime": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z",
            "userPrincipalName": upn,
            "ipAddress": ip,
            "appDisplayName": "Office 365",
            "status": {"errorCode": 0},
            "authenticationProtocol": protocol,
        },
    }


def _group_add(when: datetime, actor: str) -> str:
    return (
        "<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4732</EventID>"
        f"<TimeCreated SystemTime='{when.strftime('%Y-%m-%dT%H:%M:%S.%f')}0Z'/><EventRecordID>9</EventRecordID>"
        "<Channel>Security</Channel><Computer>dc01.contoso.local</Computer></System><EventData>"
        "<Data Name='MemberSid'>S-1-5-21-1-2-3-1111</Data>"
        "<Data Name='TargetUserName'>Administrators</Data><Data Name='TargetDomainName'>Builtin</Data>"
        f"<Data Name='SubjectUserName'>{actor}</Data><Data Name='SubjectDomainName'>CONTOSO</Data>"
        "</EventData></Event></Events>"
    )


def _case(tmp_path: Path, cloud_user: str, windows_user: str = "alex") -> CaseStore:
    """A device code sign-in in Entra, then the same person adding a local administrator."""
    logs = tmp_path / "logs"
    logs.mkdir()
    rows = [
        _signin(T0 - timedelta(hours=2, minutes=index), f"{name}@contoso.com", f"s{index}")
        for index, name in enumerate(["bea", "cal", "dee", "eli", "fay"])
    ]
    rows.append(_signin(T0, cloud_user, "dc", protocol="deviceCode", ip="203.0.113.50"))
    (logs / "signin.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    (logs / "security.xml").write_text(_group_add(T0 + timedelta(hours=1), windows_user), encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    return store


def _chain_ids(store: CaseStore) -> list[set[str]]:
    rows = store.execute("SELECT timeline FROM chains").fetchall()
    return [{item["analytic_id"] for item in json.loads(timeline)} for (timeline,) in rows]


def test_organization_domain_joins_windows_and_entra_alerts(tmp_path: Path) -> None:
    with _case(tmp_path, "alex@contoso.com") as store:
        run_detections(store, packaged_rules_dir())
        assert _chain_ids(store) == [{"TW-DEVICECODE-001", "sigma:tw-privileged-group"}]


def test_other_domains_do_not_join(tmp_path: Path) -> None:
    with _case(tmp_path, "alex@partner.com") as store:
        run_detections(store, packaged_rules_dir())
        assert _chain_ids(store) == []


def test_tuning_aliases_join_accounts_named_differently(tmp_path: Path) -> None:
    tuning = parse_tuning({"identities": [{"user": "alex.barnes@contoso.com", "also": ["abarnes"]}]})
    with _case(tmp_path, "alex.barnes@contoso.com", windows_user="abarnes") as store:
        run_detections(store, packaged_rules_dir())
        assert _chain_ids(store) == []
        run_detections(store, packaged_rules_dir(), tuning)
        assert _chain_ids(store) == [{"TW-DEVICECODE-001", "sigma:tw-privileged-group"}]


def test_tuning_domains_count_as_organization_domains(tmp_path: Path) -> None:
    tuning = parse_tuning({"domains": ["partner.com"]})
    with _case(tmp_path, "alex@partner.com") as store:
        run_detections(store, packaged_rules_dir(), tuning)
        assert _chain_ids(store) == [{"TW-DEVICECODE-001", "sigma:tw-privileged-group"}]
