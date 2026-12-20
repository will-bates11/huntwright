# ADR 0006: MIT

Status: Accepted (owner decision, 2026-12-20)
Date: 2026-12-20

## Context

[ADR 0004](0004-license-apache-2.md) chose Apache-2.0 while the repository was private. Before the first public release the owner asked for the MIT License instead. Every commit up to this change has one author, who holds the copyright, so no other contributor's agreement is needed, and no release was published under Apache-2.0.

## Decision

Release the project under the MIT License. The text is in `LICENSE` at the repository root, and `pyproject.toml` declares `MIT`.

## Consequences

- MIT carries no express patent grant and no patent retaliation clause, which Apache-2.0 has. This was option 2 in ADR 0004.
- The runtime dependencies, DuckDB and PyYAML, are MIT. The optional `evtx` reader and the event log fixture taken from it are MIT or Apache-2.0, and are used under MIT.
- Splunk's attack_data recordings, which the real-recording benchmark downloads, are Apache-2.0 and are not part of this repository. The benchmark file holds only their paths, hashes and expected alerts.
- Copyleft detection engines stay out of bounds, and SigmaHQ rules are still not vendored ([ADR 0003](0003-sigma-engine.md)).
- The AIR-DS-2026-001 corpus is separately CC BY-NC 4.0 and is not part of this repository.
