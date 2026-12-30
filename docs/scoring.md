# Scoring

Aegis calculates two numbers: a **priority** for each finding, which puts the list in order, and a **posture** for the organization, which shows a trend. Both are arithmetic you can repeat by hand. The code is [`packages/core/src/risk.ts`](../packages/core/src/risk.ts).

## Severity

The rule that produced a finding sets its severity, and the rule's rationale says why. Severity describes the condition alone. It does not depend on the asset. No rule in version 0.1 produces `critical`: what Aegis can see from outside does not justify it.

## Priority

Priority runs from 0 to 100, highest first. It is the sum of these steps:

| Step                        | Amount                                                                                                              |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Severity                    | critical 85, high 65, medium 40, low 18, info 5                                                                     |
| Criticality of the asset    | severity points × factor, rounded, minus the severity points. Factors: critical 1.25, high 1.12, normal 1, low 0.75 |
| Open for 30 to 89 days      | +3                                                                                                                  |
| Open for 90 days or more    | +6                                                                                                                  |
| Came back after being fixed | +5                                                                                                                  |
| Cap                         | whatever brings the sum down to 100                                                                                 |

Age and recurrence do not apply to `info` findings, because information does not become urgent by getting old. Halves round up.

Severity and asset criticality together give:

| Severity | Critical asset        | High | Normal | Low |
| -------- | --------------------- | ---- | ------ | --- |
| critical | 100 (capped from 106) | 95   | 85     | 64  |
| high     | 81                    | 73   | 65     | 49  |
| medium   | 50                    | 45   | 40     | 30  |
| low      | 23                    | 20   | 18     | 14  |
| info     | 6                     | 6    | 5      | 4   |

### Example

An expired certificate (`high`) on a critical asset, open for 120 days, fixed once before:

```text
High severity                +65
Critical-criticality asset   +16    65 × 1.25 = 81.25, rounded to 81
Open for 120 days             +6
Came back after being fixed   +5
Total                         92
```

The web app, the API (`riskSteps`) and `aegis findings show` all list these steps. If they do not add up to the total, that is a bug.

Priority is calculated when a scan confirms the finding and when someone changes the asset's criticality. The age step therefore moves at the next scan, not at midnight.

## Posture

Posture is a weighted mean over assets. Each asset contributes 100 minus the highest priority among its unresolved findings:

```text
posture = sum of weight × (100 − worst priority)  ÷  sum of weights
```

Weights by criticality: critical 3, high 2, normal 1, low 0.5. The result is rounded to a whole number.

For example, a critical asset whose worst finding is 65, a normal one at 18 and a low one with none:

```text
(3 × 35 + 1 × 82 + 0.5 × 100) ÷ 4.5 = 52.7, shown as 53
```

What counts:

- Only active assets that have been scanned. Excluded assets and assets that no longer resolve are left out.
- **Accepted findings count.** Accepting a risk is a decision, not a fix, so it does not improve the number.
- **An asset that could not be assessed is left out**, not scored as perfect. An asset counts as assessed once it has an unresolved finding, or once at least one TLS or HTTP check gave a definite answer. Reports state how many were left out.
- With nothing to score there is no posture, rather than 100.

Only the worst finding on an asset matters, so fixing small things on an asset that has a large problem does not move the number.

## What the numbers do not mean

They are not a probability of being breached, and they are not comparable between organizations, because criticality is your own judgement. The constants are choices made by the project, not the result of a study. If they do not suit you, change them in one file; the displayed steps follow.
