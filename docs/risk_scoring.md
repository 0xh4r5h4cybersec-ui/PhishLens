# Risk Scoring (Phase 7)

`score_findings()` accepts findings from URL, email, and attachment analyzers, plus an optional IOC report. It preserves every finding and its evidence while attaching a base weight and the actual contribution after caps.

## Default severity weights

| Finding severity | Base points |
|---|---:|
| Informational | 0 |
| Low | 5 |
| Medium | 25 |
| High | 50 |
| Critical | 75 |

The highest applicable category, per-title, and overall limits reduce the contribution. Identical findings with the same title, severity, and evidence count once. Allocation is strongest-first so changing input order does not change the total.

## Weak-signal overrides

Some analyzer findings are deliberately assigned smaller values than their general severity weight:

| Finding | Points | Reason |
|---|---:|---|
| Unencrypted HTTP scheme | 1, at most 2 total | HTTP lacks transport encryption, but is not proof of phishing |
| Urgent language | 2, at most 5 total | Urgency is common in lures and legitimate notices |
| Payment-themed wording | 3, at most 5 total | Payment terms need message and transaction context |
| Password reset wording | 3, at most 5 total | Legitimate services send reset messages too |
| Possible brand impersonation | 12 | Name/domain disagreement is a lead, not proof |
| Registration age not checked | 0 | Missing external metadata is not evidence of risk or safety |
| Missing Authentication-Results / Received headers | 0 | Absence or presence alone does not establish authentication |
| IOC suspicious-hostname heuristic | 5 | Lexical heuristics are weak context only |

## Category caps

| Category | Maximum contribution |
|---|---:|
| URL | 80 |
| Email authentication | 80 |
| Email identity | 80 |
| Email content | 80 |
| Attachment | 85 |
| IOC | 35 |
| Other | 75 |

The entire case is capped at 100. Category caps reduce repeated or overlapping signals while allowing several independent categories to corroborate one another.

## Classification

| Score | Classification |
|---:|---|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

These thresholds and all weights/caps can be changed by passing a `ScoringConfig`. Unknown severities are treated as informational. Scores are estimates, not definitive phishing or malware verdicts; missing results do not count as clean evidence. Analysts should inspect findings and next steps before acting.

## Detection provenance

Each scored finding carries a stable `PLH-...` rule ID, ruleset version, category, severity, rationale, evidence, recommended next step, and evidence-source class. Each assessment carries an analyzer-contract version, detection-ruleset version, and scoring configuration ID. Local history stores these fields with redacted finding evidence; rows created before provenance support are labeled `legacy`. See [detection_provenance.md](detection_provenance.md) for the ID/versioning policy.
