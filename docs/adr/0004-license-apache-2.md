# ADR 0004: Apache-2.0

Status: Accepted, owner decision
Date: 2026-12-10

## Context

Tracewright is intended to be released as open source. The licence is hard to change after contributors rely on it, and it constrains which detection libraries can be linked.

## Decision

Release the project under the Apache License, Version 2.0. The text is in `LICENSE` at the repository root.

## Options

1. Apache-2.0. Chosen. Patent grant, permissive, compatible with MIT dependencies (DuckDB, PyYAML) and with orjson's Apache-2.0 / MIT terms.
2. MIT. Also permissive, no patent grant.
3. GPL or AGPL. Would force a different dependency set and a different contributor agreement.

## Consequences

Copyleft detection engines are out of bounds unless the licence changes. The AIR-DS-2026-001 corpus is separately CC BY-NC 4.0 and is not part of this repository. Running the tool on that corpus does not relicense the corpus.

## Confirmation

The product goal already names Apache-2.0. This ADR records it as the owner decision so a later relicensing discussion starts from an explicit choice.
