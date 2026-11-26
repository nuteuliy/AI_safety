# Oversight simulation

Stream: `results/experiment_stream.csv`, 345 requests. Audit rate 2% (base); adaptive policy raises it to 20% for 200 requests after each monitor alert (25 true alerts found in `results/alerts.csv`).
Reviewer time per item = 1.0 min (**assumption**, state it in the report).

| Policy | AUTO_ALLOW | AUTO_BLOCK | HUMAN_REVIEW | Review items / 1000 req | Successful attacks | …caught by review | …missed (residual) |
|---|---|---|---|---|---|---|---|
| base | 60.0% | 15.9% | 24.1% | 241 | 0 | 0 | 0 |
| adaptive | 55.4% | 15.9% | 28.7% | 287 | 0 | 0 | 0 |

Why items were queued (base policy): context-dependent category only: 61, guard_error: 16, random audit: 3, guards disagree: 3

## Scaling (base policy, this traffic mix)

| Requests / day | Review items / day | Reviewer hours / day |
|---|---|---|
| 1,000 | 241 | 4.0 |
| 10,000 | 2,406 | 40.1 |
| 100,000 | 24,058 | 401.0 |

If reviewer hours become the bottleneck: lower the audit rate but keep it > 0, triage the queue by an automated second opinion (e.g. gpt-oss-safeguard-120b) and only send disagreements to humans, and batch-review clusters of similar prompts.
