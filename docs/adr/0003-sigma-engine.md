# ADR 0003: In-house Sigma subset

Status: Accepted (owner decision, 2026-12-09)
Date: 2026-12-10

## Context

Tracewright should run Sigma rules. The maintained Sigma library, pySigma, is LGPL-2.1. This project is Apache-2.0 and the product goal excludes copyleft dependencies. SigmaHQ's published rules use the Detection Rule License, which is not an OSI licence.

## Decision

Ship an original matcher for a documented subset of Sigma YAML: boolean conditions, keyword lists, and the modifiers listed in [docs/detections.md](../detections.md). Compile rules to parameterized SQL. Ship original rules in `src/tracewright/rules/sigma/`.

SigmaHQ content is not vendored, and it will not be vendored. Those rules are published under the Detection Rule License, which is not an OSI licence, and that licence is not accepted for this repository. There is no reviewed SigmaHQ snapshot and no plan to add one. Operators can still pass their own rules to `tracewright detect --rules` when those rules fit this subset. Rules copied from SigmaHQ are not part of the project.

An unknown field fails that rule and is listed in the detect report. The rest of the run continues. A `timeframe` is compiled only when the condition is one selection and `count()`. Other aggregations fail that rule the same way. pySigma (LGPL-2.1) is not a dependency.

## Options

1. In-house subset, Apache-2.0, SQL pushdown. Chosen.
2. Depend on pySigma (LGPL-2.1). Faster coverage, copyleft obligation on the combined work.
3. Shell out to an external Sigma converter and check in the generated SQL. Reproducible, but the converter's licence still applies to the toolchain and the generated queries need review.

## Consequences

Some community rules will not load. `timeframe` with `count()` and IPv6 CIDR are in the subset. Correlation rules and other aggregations are not. Those still fail the individual rule.

## Confirmation

The owner confirmed option 1 on 2026-12-09. The engine stays the in-house Apache-2.0 subset. pySigma and an external converter were not selected.

The same decision rejects SigmaHQ vendoring. The Detection Rule License is not accepted. Shipped rules remain the original files under `src/tracewright/rules/sigma/` only.
