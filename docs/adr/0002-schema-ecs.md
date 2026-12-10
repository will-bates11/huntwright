# ADR 0002: ECS-aligned event model

Status: Accepted, owner decision
Date: 2026-12-10

## Context

Detections, hunt, and the UI need one field list. The inputs include Elastic documents that are already ECS and Microsoft tables that are not. OCSF is the other serious candidate: it has explicit event classes and growing vendor support.

## Decision

Use ECS dotted names as the public field names (`user.name`, `source.ip`, `event.action`) and store them as flat DuckDB columns. A small `extra` JSON object keeps a few non-secret vendor scalars. Sigma rules target this model, not the original column names.

## Options

1. ECS-aligned flat columns. Chosen. Matches the Elastic half of a typical export and keeps SQL simple.
2. OCSF event classes. Clearer semantics for finding types, a larger mapping, and a different rule language for anyone who already writes ECS or Sigma.
3. A private field list with no external names. Easier to change, harder for a new analyst to learn, and a second mapping if we later export OCSF.

## Consequences

Rules written for raw Sentinel columns do not run until someone maps those names onto this schema, which the normalizer does at ingest. Adding a column is cheap. Renaming one breaks saved hunts and shipped rules.

## Confirmation

The public field names are a compatibility surface. Confirm ECS-aligned names, or switch the public names to OCSF before other people write rules.
