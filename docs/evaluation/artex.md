# AIR-DS-2026-001 evaluation

## Credit

Dataset: AIR-DS-2026-001, ARTEX vs Mizan Chain, version 1.0.0.
Author: Renzon Cruz.
Publisher: Agentic Incident Response.
Licence: CC BY-NC 4.0. Non-commercial use requires attribution. Commercial use needs a separate licence from the publisher.
Location: https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain

The dataset card states that version 1.0.0 has no attack timeline and no labels. It also states that the first prompt was 6 December 2026 at 18:42 UTC, the first portal request was 18:46:01 UTC, and the last action was 7 December 2026 at 00:05:03 UTC. A labelled timeline is planned for v1.2.0.

## What was run

The corpus was not ingested. The Hugging Face dataset is gated (`gated: auto`). File download returns HTTP 401 unless the client is authenticated as an account that has accepted the terms. This environment had no `HF_TOKEN` or `HUGGING_FACE_HUB_TOKEN`. No Azure Logs or ELK Logs files were saved, opened, or copied into the repository.

Because the logs were not read, this note does not claim detections, reconstructed chains, account names, addresses, or secret locations from the tenant. Publishing those from the public write-up would not be a Tracewright result.

The downloader is `scripts/download_artex.py`. It requests only `Azure Logs/*` and `ELK Logs/*`, requires `--i-accept-cc-by-nc`, reads the token from the environment, and refuses a destination inside the repository unless Git ignores it.

## What the harness can score

`tracewright eval` is implemented. With no label file it reports alert and chain counts. With a `tracewright.eval.v1` file it scores technique recall, optional entity recall, tactic order against the best chain, and precision when the file says the labels are exhaustive. The label schema is in [labels.md](labels.md). When v1.2.0 publishes its timeline, convert it into that schema rather than changing the scorer to guess field names.

A synthetic case in the test suite exercises the same pipeline the corpus run would use: web login burst, a suspicious web request, a Kubernetes secret read, an Azure VM run command, a successful sign-in, a Graph directory-role call, and an Entra role assignment. That test is not this dataset. It checks that the code path can emit cadence, spray, foothold, and privilege-assignment alerts and can score a label for `T1098.003`.

## Gaps

- No measurement against the real exports: recall, false positives, and chain quality on AIR-DS-2026-001 are unknown.
- Sentinel's own alerts are not in v1.0.0, so imported-alert correlation cannot include them until a later release.
- Identical requests in the same second collapse in `events_deduped`. Cadence and sprays use the uncollapsed table. A dual ingest of Sentinel and Elastic will inflate those counts.
- The eight hour link window and the 12 hour foothold window are defaults, not tuned on this corpus.
- Secrets in the corpus, if the download is run later, must stay out of git. Reports redact known secret shapes and keep only a hash prefix.

Re-run when a token is available:

```bash
export HF_TOKEN=...
python scripts/download_artex.py --dest /tmp/artex-data --i-accept-cc-by-nc
tracewright ingest --case artex --case-dir /tmp/tracewright-cases --input /tmp/artex-data
tracewright detect --case artex --case-dir /tmp/tracewright-cases
tracewright eval --case artex --case-dir /tmp/tracewright-cases
```

Keep `/tmp/artex-data` and the case directory outside the repository.
