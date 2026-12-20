"""Logs written by someone else: what each is stored as and exactly which alerts it raises.

The samples are in tests/fixtures/public-samples, with their source and licence. Each is
run alone, so the expectations do not depend on one another. An expectation is the whole
list of alerts, so a new miss and a new false alarm both fail. Where a sample should raise
more than it does, the expectation is what it raises today and the comment names the issue;
fixing the issue means updating the line.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from huntwright.detect.run import packaged_rules_dir, run_detections
from huntwright.ingest.run import ingest_paths
from huntwright.store import CaseStore

ROOT = Path(__file__).resolve().parent / "fixtures" / "public-samples"

# path: (log product, log service, events, alerts)
SAMPLES: dict[str, tuple[str, str, int, list[str]]] = {
    "cloudtrail/malicious/cloudtrail_iam_escalation.json": ("aws", "cloudtrail", 6, ["HW-AWS-003", "HW-STAGE-001"]),
    "cloudtrail/benign/cloudtrail_normal_operations.json": ("aws", "cloudtrail", 4, []),
    "azure-ad-signin/malicious/azure_brute_force.json": ("entra", "signinlogs", 8, ["HW-GUESS-001"]),
    # Legacy clients stopped at MFA or by Conditional Access, three accounts from one address.
    "azure-ad-signin/malicious/azure_mfa_bypass.json": ("entra", "signinlogs", 4, ["HW-LEGACY-001"]),
    "azure-ad-signin/benign/azure_normal_corporate.json": ("entra", "signinlogs", 4, []),
    "okta/malicious/okta_credential_stuffing.json": ("okta", "okta", 12, ["HW-GUESS-001"]),
    "okta/benign/okta_normal_logins.json": ("okta", "okta", 7, []),
    "k8s-audit/malicious/k8s_exec_secret_exfil.json": (
        "k8s",
        "audit",
        7,
        ["sigma:hw-k8s-pod-exec", "sigma:hw-k8s-secret"],
    ),
    "k8s-audit/benign/k8s_normal_operations.json": ("k8s", "audit", 5, []),
    # The encoded command is cut short in the sample, so it cannot be decoded: a low alert.
    "sysmon/malicious/sysmon_attack.xml": (
        "windows",
        "sysmon",
        5,
        ["HW-PS-002", "sigma:hw-lsass-access", "sigma:hw-lsass-remote-thread"],
    ),
    "sysmon/benign/sysmon_normal.xml": ("windows", "sysmon", 3, []),
}


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_sample_is_stored_and_judged_as_expected(name: str, tmp_path: Path) -> None:
    product, service, count, expected = SAMPLES[name]
    # Copied out first: how a file is read can depend on the folders it sits in, and the
    # checkout's own path must not be one of them.
    copy = tmp_path / Path(name).name
    shutil.copy(ROOT / name, copy)
    with CaseStore(tmp_path / "case.duckdb") as store:
        result = ingest_paths(store, [copy])
        _report, alerts = run_detections(store, packaged_rules_dir())
        stored = store.execute("SELECT log_product, log_service, count(*) FROM events GROUP BY ALL").fetchall()
    assert (result.files_failed, result.malformed, result.skipped_records) == (0, 0, 0)
    assert stored == [(product, service, count)]
    assert sorted(alert.analytic_id for alert in alerts) == expected


def test_every_sample_has_an_expectation() -> None:
    on_disk = {path.relative_to(ROOT).as_posix() for path in ROOT.rglob("*") if path.suffix in {".json", ".xml"}}
    assert on_disk == set(SAMPLES)


def test_benign_samples_raise_nothing() -> None:
    benign = {name: alerts for name, (_p, _s, _n, alerts) in SAMPLES.items() if "/benign/" in name}
    assert len(benign) == 5 and not any(benign.values())
