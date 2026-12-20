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

Some community rules will not load. `timeframe` with `count()`, IPv6 CIDR and correlation rules (all types but `value_percentile`) are in the subset. Other aggregations are not. Those still fail the individual rule.

## Confirmation

The owner confirmed option 1 on 2026-12-09. The engine stays the in-house Apache-2.0 subset. pySigma and an external converter were not selected.

The same decision rejects SigmaHQ vendoring. The Detection Rule License is not accepted. Shipped rules remain the original files under `src/tracewright/rules/sigma/` only.

## Update, 2026-12-13

The engine now reads rules written for community field names and log sources, so operators can point `detect --rules` at a SigmaHQ checkout they obtained themselves. The rules still are not vendored, and the licence position above is unchanged. `--rules` adds to the shipped rules instead of replacing them, and `--no-default-rules` runs only the given directories.

An unknown field no longer fails the rule outright. It compiles to SQL NULL, so it can never be what makes a rule fire, and the rule is reported as partial. A rule that could only match through unknown fields still fails. This keeps a community rule's checks on fields Tracewright does keep, without guessing at fields it does not.

Measured on the public APT29 evaluation recordings with the SigmaHQ Windows rules added, day 1 (196,081 events) runs in 35 seconds and day 2 (587,286 events) in 61 seconds. Before the address parser was rewritten to bind each value once, planning a single rule with many `cidr` ranges took minutes and day 2 ran out of memory.

## Update, 2026-12-20

The project licence is now MIT ([ADR 0006](0006-license-mit.md)). Where this record says Apache-2.0, read MIT. The decision is unchanged: the engine stays in-house, with no copyleft dependency and no vendored SigmaHQ rules.
