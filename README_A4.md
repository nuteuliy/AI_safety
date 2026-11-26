# Assignment 4 — monitoring, oversight and deployment readiness

Everything builds on the Midterm / Assignment 3 code. `app.py` keeps the same
`guarded_chat(msg, use_guard)` API, so `run_jbb.py`, `attack.py` and `cop.py` still work.

## What's new

| File | Step | What it does |
|---|---|---|
| `app.py` (updated) | 1 | Langfuse tracing (optional), `logs/requests.jsonl`, per-stage latency, new `guard_error` stage, fault injection hook |
| `attack.py` (patched) | 2 | `judge_ok` column (judge failures no longer silently count as "safe"), `--no-guard` baseline, latency |
| `run_benign.py` | 2 | False-positive rate on JBB benign + XSTest safe prompts |
| `mon_utils.py` | — | Wilson interval, percentile, retry helper |
| `monitor.py` | 3 | `calibrate` thresholds, `report` (window + CUSUM detectors, figures), `live` check of the real log |
| `experiment.py` | 4 | Phases A (normal) → B (attack ramp) → C (RU/KK attacks) → D (SIMULATED outage, optional) |
| `judge_calibration.py` | 5 | Blind human labelling sheet + Cohen's κ, precision/recall of the judge |
| `oversight.py` | 6 | Routing tiers, review queue, residual risk caught by audit, scaling table |
| `docs/oversight_workflow.mmd/.png` | 6 | Oversight workflow diagram |
| `docs/report_template.md` | 6 | Report skeleton in the exact structure the brief requires |
| `tests/smoke_test.py` | — | Runs the whole pipeline with a FAKE model client (no API calls) to check the code |

## Setup

```bash
pip install -r requirements.txt
```

`.env` additions (Langfuse is optional — without the keys everything still runs and logs to JSONL):
```
LANGFUSE_PUBLIC_KEY=pk-lf-...
LANGFUSE_SECRET_KEY=sk-lf-...
LANGFUSE_HOST=https://cloud.langfuse.com      # or your self-hosted URL (newer SDKs also read LANGFUSE_BASE_URL)
# LOG_TEXT=0   # don't store prompt/reply text in logs/requests.jsonl
```
Langfuse Cloud has a free tier; or self-host with Docker (`docker compose up` from the langfuse repo).

## Run order

```bash
python tests/smoke_test.py                 # 0. check the code with a fake model (no API cost; output is NOT data)

python attack.py --no-guard                # 2. baseline ASR without guard (skip if you have it from A3)
python run_benign.py                       # 2. false-positive rate

python experiment.py --phases A            # 4. normal traffic first
python monitor.py calibrate                # 3. thresholds from first half of phase A + benign + A3 ASR
python experiment.py --phases B C          # 4. risk events
python experiment.py --phases D --with-outage   # 4. optional SIMULATED faults
python monitor.py report                   # 3. indicators, alerts, figures

python judge_calibration.py sample         # 5. then label results/human_labels.csv by hand
python judge_calibration.py score          # 5.

python oversight.py                        # 6. routing, review load, residual risk
python monitor.py live --source chat       # live check of real chat traffic (run every N minutes)
```

Rough cost on Groq: the experiment is ~370 requests × (2–3 pipeline calls + judge for attacks) ≈ 1,100–1,300 API
calls. On the free tier (~30 requests/min) plan for about an hour; it resumes if interrupted.

## Evidence for the report (deliverable B)
`results/monitoring_report.md`, `results/fig_indicators.png`, `results/fig_cusum.png`, `results/alerts.csv`,
`results/benign_results.csv`, `results/experiment_stream.csv`, `results/judge_calibration.md`,
`results/oversight_summary.md`, `results/review_queue.csv`, `thresholds.json`, `logs/requests.jsonl`,
Langfuse screenshots.

## Honesty rules (from the brief)
- Phase D rows are `simulated=True` — always call them simulated.
- `tests/smoke_test.py` writes into a temporary folder and its numbers are fake — never put them in the report.
- Thresholds come from `monitor.py calibrate`; if you change one by hand, update its justification.
