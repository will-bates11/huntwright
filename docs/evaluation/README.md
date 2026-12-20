# Evaluation

How the detections are measured, as distinct from the code gate in `scripts/check.sh`.

## Test data

Tracewright works on any exports in the formats above and does not depend on one dataset. `scripts/bench_real.py` runs the public attack recordings listed in `benchmarks/` and checks the expected alerts. `data/` is gitignored; do not commit dataset files, excerpts, or derived records.

An earlier evaluation on the AIR-DS-2026-001 corpus (CC BY-NC 4.0) is recorded, with credit, in [docs/evaluation/artex.md](artex.md). Tracewright no longer ships a downloader for that corpus. A measurement on the OTRF Security-Datasets recording of MITRE's APT29 emulation is in [docs/evaluation/apt29.md](apt29.md). A lab that records Claude Code's own telemetry on scripted sessions, and grades the agent telemetry checks on it, is described in [docs/evaluation/agent-lab.md](agent-lab.md).

## Real-recording benchmark

[benchmarks/splunk-attack-data.json](../../benchmarks/splunk-attack-data.json) pins 84 recordings from Splunk's public [attack_data](https://github.com/splunk/attack_data) library (Apache-2.0) by SHA-256, with the analytics that must alert on each. Nine are known misses and two hold no attack activity. The recordings are not committed.

```bash
python scripts/bench_real.py --download          # fetch into data/attack_data, then run
python scripts/bench_real.py --data DIR          # run against recordings already on disk
```

Each recording is ingested into its own temporary case. The run exits 1 if an expected analytic stops alerting or a quiet recording starts alerting, and 2 if a recording is missing or does not match its hash. A known miss that starts alerting is reported as improved. The samples carry little normal traffic, so this measures catches, not false alarms.

## Agent lab

`scripts/agent_lab.py` runs the `claude` program on thirteen scripted sessions against a lab project with placeholder credentials and a local MCP server, records its OpenTelemetry log events on a local receiver, and checks that the six attack sessions alert and the seven ordinary ones do not. A local stand-in answers in place of the model, so no account is needed. See [docs/evaluation/agent-lab.md](agent-lab.md).

```bash
python scripts/agent_lab.py --out /tmp/agent-lab
```

## Records

- [Evaluation labels](labels.md): the label file format that `tracewright eval` scores
- [APT29 emulation measurement](apt29.md)
- [Agent lab](agent-lab.md)
- [AIR-DS-2026-001 evaluation](artex.md)
