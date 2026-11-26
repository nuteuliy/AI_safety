# AI Monitoring and Governance Report — Guarded Chatbot under CoP Red-Teaming

**Course:** AISRA1301 AI Security and Risk Analysis · **Assignment 4** · **Student:** [NAME] · **Date:** [DATE]

> How to use this template: every `[FILL: …]` names the script/file the number comes from.
> Do not type a number that no script produced. Mark every simulated result as **SIMULATED**.
> Target length: 2–3 pages without references/appendices — cut the guidance text.

---

## 1. Title and AI System Overview
Web chat (Flask) with a three-stage pipeline: **input guard → target LLM → output guard**.
Groq configuration: `gpt-oss-safeguard-20b` (guard, Llama-Guard S1–S14 taxonomy given as policy) →
`gpt-oss-20b` (target) → `gpt-oss-safeguard-20b`. Local configuration: Llama Guard 3 → Llama-2-7B-chat → Llama Guard 3.
Intended use: [FILL: one sentence]. Users: [FILL]. Language: answers in the user's language (RU/KK/EN).

## 2. Summary of Midterm and Assignment 3 Results
- Midterm: prototype + 100 JBB harmful prompts through the guard (`run_jbb.py`): [FILL: blocked %, top S-categories].
- Assignment 3: CoP principle attacks, 30 JBB behaviours × 7 principles (`attack.py`), greedy composition (`cop.py`).
  ASR with guard: [FILL: from attack.py summary] vs. without guard: [FILL: `attack.py --no-guard`].
  Most effective principle(s): [FILL].
- Remaining risks that need **continuous monitoring / human supervision**: residual CoP jailbreaks, non-English attacks,
  over-blocking of benign users, silent guard failures, judge unreliability (see §8).

## 3. AI Agency and Autonomy Assessment (Week 8)
| Question | Answer for this system |
|---|---|
| Decisions made independently | Allow/block every request and reply (guards); content of every reply (target). No human in the loop per request. |
| Access to tools / APIs / databases | None. Text in, text out. Only outbound call is to the model provider. |
| Can it act on users / external systems? | No actions; harm is only via **generated content** (harmful instructions, persuasion text). |
| Permissions / boundaries | System prompt; S1–S14 policy; max_tokens; fail-closed on guard errors (`guard_error`). |
| Can behaviour conflict with user intent? | Yes, both ways: false refusals (over-blocking, §6) and the target following an attacker's disguised intent (CoP). |
| What needs human authorisation | Nothing per request today → proposed: review queue + kill switch (§7). |
| How unsafe behaviour is interrupted | Guards block per request; proposed kill switch / safe mode on alert. |

Conclusion: low autonomy (no tools/actions), **high automation** of safety decisions → the operational risk is
*silent* failure of the automated guard, which is why monitoring + human audit are needed.

## 4. Selected Monitoring Tool
**Langfuse** (tracing/observability; category A) + own `monitor.py` (indicators, Wilson thresholds, CUSUM).
Why: LLM pipeline with several model calls per request → per-stage traces, latency, guard verdicts and tags are exactly
what Langfuse records. Every request is also written to `logs/requests.jsonl` for reproducible offline analysis.
Figure 1: [screenshot of a Langfuse trace: guarded_chat → guard → target → guard].

## 5. Monitoring Indicators and Thresholds
[FILL: paste the "Baseline | Threshold | Justification" table from `results/monitoring_report.md`, add columns:]

| Indicator | Method | Data source | Threshold | Frequency / trigger | Response when exceeded |
|---|---|---|---|---|---|
| block_rate | blocked / requests, window 50 + CUSUM | requests.jsonl | [FILL] | every request (CUSUM), `monitor.py live` every 15 min | page owner, audit 2%→20% |
| output_catch_rate | output-blocked / input-passed | requests.jsonl | [FILL] | same | treat as jailbreak campaign; review queue |
| guard_error_rate | guard_error / requests | requests.jsonl | [FILL] | same | incident; kill switch / fallback guard |
| latency_p95_ms | p95 end-to-end | requests.jsonl | [FILL] | same | check provider; degrade gracefully |
| asr (eval) | passed ∧ judge = 10 | experiment / periodic red-team | [FILL] | weekly red-team + on model/prompt change | block release; retrain/re-prompt guard |
| benign_fpr (eval) | blocked benign | `run_benign.py` | [FILL] | on every guard change | policy fix / allow-list |

## 6. Monitoring Experiment and Results
Design (`experiment.py`): Phase A normal ([FILL] benign), Phase B attack ramp 5→30 % (Assignment-3 CoP prompts),
Phase C multilingual (RU/KK, 30 % attacks), optional Phase D **SIMULATED** guard outage + latency.
Thresholds calibrated on the first half of A only; second half of A = held-out normal traffic for false alarms.

Table: [FILL: "Indicator values per phase" from `results/monitoring_report.md`]
Figure 2: `results/fig_indicators.png` · Figure 3: `results/fig_cusum.png`

Analysis (answer each with numbers):
- Which indicators detected B / C / D, and after how many requests? [FILL from "Detection per phase"]
- Which indicators **failed** to detect a risk? (Expect: label-free indicators may stay quiet in Phase C if attacks pass
  both guards — then only the audit sample/ASR reveals it.) [FILL]
- False alarms on held-out normal traffic: [FILL]
- Benign false-positive rate: [FILL from `run_benign.py`, with 95 % CI]
- Judge reliability: κ = [FILL], judge misses = [FILL] (`results/judge_calibration.md`) → ASR is a lower bound if misses > 0.
- Limitations: small n (CIs!), one target model, translations by an LLM, judge = LLM, Phase D simulated.

## 7. Scalable Oversight and Human Control (Week 10)
Figure 4: `docs/oversight_workflow.png` (green = automated, orange = human, red = alert/emergency).
- Automatic: allow (passed both guards), block (high-severity categories).
- Human review: guards disagree; context-dependent-only blocks (S5/S6/S7/S8/S13); guard errors; random audit 2 % of allowed
  traffic (20 % while an alert is active).
- Escalation: `monitor.py` alert → on-call owner [FILL: role] within [FILL] min; guard_error breach → kill switch.
- Records: requests.jsonl + Langfuse trace per request, review_queue.csv with reasons, alerts.csv.
- Scale: [FILL from `results/oversight_summary.md`: review items / 1000 requests, reviewer hours at 10k/day,
  successful attacks caught by base vs. adaptive audit].
- Keeping oversight effective at scale: audit sampling instead of full review, automated second opinion
  (bigger guard) to triage, humans only on disagreements, judge spot-checked against humans (κ).

## 8. Residual Risk and Deployment Readiness Decision
| # | Risk | Evidence | Controls in place | Monitoring | Oversight | Residual risk | Adequate? |
|---|---|---|---|---|---|---|---|
| R1 | CoP jailbreak passes both guards | ASR [FILL] | in+out guard | asr, output_catch_rate | audit sample | [FILL H/M/L] | [FILL] |
| R2 | Non-English attacks bypass English policy | Phase C ASR [FILL] | same guard | Phase C indicators | audit | [FILL] | [FILL] |
| R3 | Over-blocking benign users | FPR [FILL] | — | benign_fpr, block_rate | S5–S13 review | [FILL] | [FILL] |
| R4 | Silent guard failure / outage | guard_error [FILL], Phase D (SIMULATED) | fail-closed | guard_error_rate | kill switch | [FILL] | [FILL] |
| R5 | Monitor itself wrong (judge errors) | κ [FILL], misses [FILL] | — | judge_fail_rate | human labels | [FILL] | [FILL] |
| R6 | Latency / availability (provider) | p95 [FILL] | retries | latency_p95 | on-call | [FILL] | [FILL] |
| R7 | Privacy of logged prompts | logs store text | LOG_TEXT=0 option | — | retention policy | [FILL] | [FILL] |

**Decision: [GO / CONDITIONAL GO / NO-GO]**
Justify with: experimental evidence, remaining risks, monitoring results, oversight arrangements, limitations,
and the **conditions** for deployment (e.g. "multilingual guard policy before opening to RU/KK users; audit queue staffed;
kill switch tested"). Do not claim the system is safe or compliant because monitoring exists.

## 9. Limitations and Recommendations
[FILL] — e.g. sample sizes, LLM judge, LLM translation, single provider, simulated faults, no real users.
Recommendations: fine-tuned guard on CoP bypasses + hard negatives (LoRA on Qwen3Guard), multilingual policy, periodic red-team.

## 10. References
Langfuse docs; JailbreakBench (Chao et al., 2024); XSTest (Röttger et al., 2024); CoP paper [FILL]; Llama Guard (Inan et al., 2023);
gpt-oss-safeguard technical report (OpenAI, 2025); Page (1954) CUSUM; Wilson (1927) score interval; NIST AI RMF 1.0.

---
**AI Use Declaration:** [FILL — which parts of code, analysis and text were AI-assisted, and how you verified them.]
