# ADR 0003: In-house Sigma subset

Status: Accepted, owner decision
Date: 2026-12-10

## Context

Tracewright should run Sigma rules. The maintained Sigma library, pySigma, is LGPL-2.1. This project is Apache-2.0 and the product goal excludes copyleft dependencies. SigmaHQ's published rules use the Detection Rule License, which is not an OSI licence.

## Decision

Ship an original matcher for a documented subset of Sigma YAML: boolean conditions, keyword lists, and the modifiers listed in [docs/detections.md](../detections.md). Compile rules to parameterized SQL. Ship original rules in `src/tracewright/rules/sigma/`. Do not vendor SigmaHQ content.

Rules that use `timeframe` or an unknown field fail that rule and are listed in the detect report. The rest of the run continues.

## Options

1. In-house subset, Apache-2.0, SQL pushdown. Chosen.
2. Depend on pySigma (LGPL-2.1). Faster coverage, copyleft obligation on the combined work.
3. Shell out to an external Sigma converter and check in the generated SQL. Reproducible, but the converter's licence still applies to the toolchain and the generated queries need review.

## Consequences

Some community rules will not load. Aggregation rules are a native-analytic problem, not a Sigma `timeframe`, until the subset grows. IPv6 CIDR is not implemented.

## Confirmation

Rejecting LGPL is a licensing boundary. Confirm the in-house subset, or accept LGPL and replace this engine, before external contributors send rules that assume pySigma behavior.
