"""Community Sigma rules for Kubernetes, run on API server audit events written by the
API server itself and by Elastic's Kubernetes integration. Every event here is invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0)
SECRET = "Synth" + "Value9x"


def _event(minute: int, user: str, verb: str, ref: dict, code: int = 200, **fields: object) -> dict:
    stamp = (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "RequestResponse",
        "auditID": f"0b3f8e2a-0000-4000-8000-{minute:012d}",
        "stage": "ResponseComplete",
        "requestURI": fields.pop("uri", f"/api/v1/{ref.get('resource', '')}"),
        "verb": verb,
        "user": {"username": f"{user}@corp.example", "groups": ["system:authenticated"]},
        "sourceIPs": ["203.0.113.30"],
        "userAgent": fields.pop("agent", "kubectl/v1.29.0"),
        "objectRef": {"apiVersion": "v1", **ref},
        "responseStatus": {"metadata": {}, "code": code},
        "requestReceivedTimestamp": stamp,
        "stageTimestamp": stamp,
        "annotations": {"authorization.k8s.io/decision": "forbid" if code == 403 else "allow"},
        **fields,
    }


def _pod(volumes: list[dict], security: dict | None = None) -> dict:
    container: dict[str, object] = {
        "name": "web",
        "image": "registry.corp.example/web:1.0",
        "command": ["/bin/sh", "-c", f"login --token {SECRET}"],
        "env": [{"name": "API_TOKEN", "value": SECRET}],
    }
    if security is not None:
        container["securityContext"] = security
    return {"kind": "Pod", "apiVersion": "v1", "spec": {"containers": [container], "volumes": volumes}}


def _raw_events() -> list[dict]:
    pods = {"resource": "pods", "namespace": "default"}
    return [
        _event(
            0,
            "alex",
            "create",
            {"resource": "pods", "namespace": "kube-system", "name": "web-1", "subresource": "exec"},
            101,
            uri="/api/v1/namespaces/kube-system/pods/web-1/exec?command=%2Fbin%2Fsh&container=web&stdin=true",
        ),
        _event(1, "blair", "create", pods, 201, requestObject=_pod([{"name": "root", "hostPath": {"path": "/"}}])),
        _event(
            2,
            "casey",
            "create",
            pods,
            201,
            requestObject=_pod([{"name": "cache", "emptyDir": {}}], {"capabilities": {"add": ["SYS_ADMIN"]}}),
        ),
        # A plain pod: no host path and no added capability.
        _event(3, "dee", "create", pods, 201, requestObject=_pod([{"name": "cache", "emptyDir": {}}])),
        _event(4, "erin", "list", {"resource": "secrets", "namespace": "default"}),
        _event(
            5,
            "finn",
            "create",
            {"resource": "rolebindings", "namespace": "default", "apiGroup": "rbac.authorization.k8s.io"},
            201,
        ),
        _event(6, "gale", "get", {"resource": "secrets", "namespace": "kube-system"}, 403),
        _event(7, "hale", "list", {"resource": "pods", "namespace": "default"}, agent="trufflehog/3.0"),
        # Malformed fields are dropped one by one, and the event is still read.
        _event(
            9,
            "kai",
            "patch",
            {"resource": ["pods"], "namespace": "x" * 400},
            10**30,
            requestObject={"spec": {"volumes": {"hostPath": "/"}, "containers": "web"}},
            annotations=["allow"],
        ),
    ]


def _elastic_events() -> list[dict]:
    # Elastic's integration nests the audit event under kubernetes.audit and rewrites the
    # dots in annotation keys.
    audit = _event(8, "ivy", "create", {"resource": "cronjobs", "namespace": "default", "apiGroup": "batch"}, 201)
    audit["annotations"] = {"authorization_k8s_io/decision": "allow"}
    audit["requestObject"] = {
        "kind": "CronJob",
        "spec": {
            "jobTemplate": {
                "spec": {"template": {"spec": _pod([{"name": "logs", "hostPath": {"path": "/var/log"}}])["spec"]}}
            }
        },
    }
    for key in ("kind", "apiVersion"):
        audit.pop(key)
    return [
        {
            "@timestamp": "2026-12-06T18:54:00.000Z",
            "data_stream": {"dataset": "kubernetes.audit_logs", "namespace": "default", "type": "logs"},
            "event": {"dataset": "kubernetes.audit_logs", "module": "kubernetes"},
            "kubernetes": {"audit": audit},
        }
    ]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("k8s")
    logs = root / "logs"
    logs.mkdir()
    (logs / "kube-apiserver-audit.log").write_text(
        "\n".join(json.dumps(item) for item in _raw_events()) + "\n", encoding="utf-8"
    )
    (logs / "elastic-k8s.ndjson").write_text(
        "\n".join(json.dumps(item) for item in _elastic_events()) + "\n", encoding="utf-8"
    )
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _users(store: CaseStore, detection: dict[str, object], category: str | None = None) -> list[str]:
    raw: dict[str, object] = {"title": "k8s sample", "id": "tw-test-k8s", "level": "high"}
    raw["logsource"] = {"product": "kubernetes", "service": "audit"}
    if category:
        raw["logsource"]["category"] = category  # type: ignore[index]
    raw["detection"] = detection
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT user_name FROM events_deduped WHERE {rule.where_sql} ORDER BY user_name", rule.params
    ).fetchall()
    return [str(row[0]).split("@")[0] for row in rows]


def _select(selection: dict[str, object]) -> dict[str, object]:
    return {"selection": selection, "condition": "selection"}


def test_every_event_is_read(store: CaseStore) -> None:
    everyone = _users(store, _select({"verb": ["create", "list", "get"]}))
    assert everyone == ["alex", "blair", "casey", "dee", "erin", "finn", "gale", "hale", "ivy"]


def test_exec_into_container_with_the_application_category(store: CaseStore) -> None:
    selection = {"verb": "create", "objectRef.resource": "pods", "objectRef.subresource": "exec"}
    assert _users(store, _select(selection), "application") == ["alex"]
    system = {"verb": "create", "objectRef.resource": "pods", "objectRef.namespace": "kube-system"}
    assert _users(store, _select(system), "application") == ["alex"]


def test_host_path_and_capabilities_from_the_pod_spec(store: CaseStore) -> None:
    assert _users(store, _select({"verb": "create", "hostPath": "*"})) == ["blair", "ivy"]
    assert _users(store, _select({"verb": "create", "objectRef.resource": "pods", "capabilities": "*"})) == ["casey"]
    assert _users(store, _select({"hostPath": "/var/log"})) == ["ivy"]


def test_object_reference_and_bare_api_group(store: CaseStore) -> None:
    assert _users(store, _select({"verb": "list", "objectRef.resource": "secrets"})) == ["erin"]
    rbac = {"objectRef.apiGroup": "rbac.authorization.k8s.io", "objectRef.resource": ["rolebindings"]}
    assert _users(store, _select(rbac)) == ["finn"]
    assert _users(store, _select({"apiGroup": "batch", "objectRef.resource": "cronjobs"})) == ["ivy"]


def test_status_request_path_and_user_agent(store: CaseStore) -> None:
    assert _users(store, _select({"responseStatus.code": [401, 403]})) == ["gale"]
    assert _users(store, _select({"requestURI|contains": "/bin/sh"})) == ["alex"]
    assert _users(store, _select({"userAgent|contains": "trufflehog"})) == ["hale"]


def test_malformed_fields_are_dropped(store: CaseStore) -> None:
    row = store.execute("SELECT http_status, extra FROM events_deduped WHERE user_name = 'kai@corp.example'").fetchone()
    assert row == (None, "{}")


def test_request_bodies_are_not_stored(store: CaseStore) -> None:
    rows = store.execute("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM events_deduped").fetchall()
    assert rows
    assert not any(SECRET in str(value) for row in rows for value in row)
