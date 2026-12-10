# Evaluation labels

`tracewright eval --case NAME --labels labels.json` scores a case when a label file exists. Without `--labels` it prints alert and chain counts and does not invent a score.

AIR-DS-2026-001 v1.0.0 has no labels. v1.2.0 is expected to add a labelled timeline. Convert that file into the schema below. Tracewright does not guess the v1.2.0 layout.

## Schema `tracewright.eval.v1`

```json
{
  "schema": "tracewright.eval.v1",
  "exhaustive": false,
  "steps": [
    {
      "id": "role-assignment",
      "technique": "T1098.003",
      "tactic": "privilege-escalation",
      "start": "2026-12-06T19:00:00Z",
      "end": "2026-12-06T19:10:00Z",
      "entities": [
        {"type": "user", "value": "ada@example.com"}
      ]
    }
  ]
}
```

- `technique` matches an alert technique exactly, or as a parent or child id (`T1098` matches `T1098.003`).
- `tactic` is the ATT&CK tactic slug used by Tracewright (`privilege-escalation`, `initial-access`, and so on).
- Time overlap allows 30 minutes of slack on each side.
- `entities` are optional. When present, entity recall requires the same type and value on a matching alert.
- `exhaustive: true` also computes precision as the share of alerts that matched a step. Leave it false when the label file is a partial timeline.

## Scores

- `technique_recall`: matched steps divided by step count.
- `entity_recall`: steps with entities that overlapped an alert, divided by those steps.
- `chain_order_score`: longest common subsequence of the labelled tactic order against the best chain, divided by the number of labelled tactics.
- `precision`: only when `exhaustive` is true.

The command writes JSON. It does not copy raw events into the score file.
