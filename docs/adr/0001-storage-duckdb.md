# ADR 0001: DuckDB file per case

Status: Accepted (owner decision, 2026-12-09)
Date: 2026-12-10

## Context

Tracewright needs a local analytical store for tens of millions of normalized events, SQL hunt, and repeatable detection queries. The store has to run without a separate database service.

## Decision

Each case is one DuckDB file, `cases/<name>/case.duckdb`. Normalized events live in the `events` table. A rebuilt `events_deduped` table supports entity analytics. Alerts and chains are tables in the same file. Parquet is not the system of record.

DuckDB 2.0.1 is the pinned runtime. It is MIT licensed.

## Options

1. DuckDB file per case. Chosen. Embedded, columnar, SQL, no service.
2. Parquet dataset as the system of record, with DuckDB attached only as a query engine. Better for interchange, more files to manage, and a second commit step on every ingest.
3. SQLite. Simpler operationally, weaker for scans over large event tables.

## Consequences

Cases are not trivially diffable. Schema changes need a migration or a rebuild from exports. Duplicate-export collapse is a Tracewright table, not a property of the raw files.

## Confirmation

The owner confirmed option 1 on 2026-12-09. One DuckDB file per case is the storage format. Parquet-as-system-of-record and SQLite were not selected.
