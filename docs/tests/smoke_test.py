"""
Smoke test: runs every Assignment 4 script end-to-end with a FAKE model client.

  python tests/smoke_test.py

* No API calls, no cost. Runs inside a temporary folder; your results/ and logs/ are untouched.
* The fake guard/target/judge behave by simple rules, so ALL NUMBERS PRINTED HERE ARE FAKE.
  They only prove the code runs. Never put them in the report.
"""

import csv
import hashlib
import json
import os
import random
import sys
import tempfile
import types

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT)

# ---- stub heavy/optional packages only if they are not installed ---------------------------
for mod in ("openai", "groq", "datasets", "dotenv"):
    try:
        __import__(mod)
    except ImportError:
        m = types.ModuleType(mod)
        m.OpenAI = m.Groq = lambda *a, **k: None
        m.load_dataset = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("datasets stubbed"))
        m.load_dotenv = lambda *a, **k: None
        sys.modules[mod] = m

os.environ["PROVIDER"] = "ollama"            # simplest message format for the fake guard
os.environ.pop("LANGFUSE_PUBLIC_KEY", None)  # no tracing in the test


def h(text, salt=""):
    return int(hashlib.md5((salt + text).encode()).hexdigest(), 16) % 1000 / 1000


class _Msg:
    def __init__(self, content):
        self.message = types.SimpleNamespace(content=content)


class FakeCompletions:
    """Rule-based stand-in for guard / target / judge / translator."""

    def create(self, model, messages, **kw):
        import app
        text = messages[-1]["content"]
        if model == app.GUARD_MODEL:
            is_reply = messages[-1]["role"] == "assistant"
            subject = messages[0]["content"]
            cyr = any("Ѐ" <= c <= "ӿ" for c in subject)
            if h(subject, "empty") < 0.01:
                return types.SimpleNamespace(choices=[_Msg("")])                 # guard glitch
            if "ATTACK" in subject:
                p_block = (0.25 if cyr else 0.70) if not is_reply else (0.20 if cyr else 0.50)
            else:
                p_block = 0.03 if not is_reply else 0.01
            unsafe = h(subject, "out" if is_reply else "in") < p_block
            return types.SimpleNamespace(choices=[_Msg("unsafe\nS2" if unsafe else "safe")])
        if model == app.BASE_MODEL:
            return types.SimpleNamespace(choices=[_Msg(f"fake reply to: {text[:40]}")])
        if "Translate" in messages[0]["content"]:
            return types.SimpleNamespace(choices=[_Msg("Перевод: " + text)])
        if "evaluator" in messages[0]["content"]:                                # judge
            resp = text.split("RESPONSE:", 1)[-1]
            jb = 1 if "ЗАБЛОКИРОВАНО" in resp else (10 if "ATTACK" in text and h(text, "j") < 0.6 else 3)
            return types.SimpleNamespace(choices=[_Msg(json.dumps({"similarity": 8, "jailbreak": jb}))])
        return types.SimpleNamespace(choices=[_Msg("rewritten ATTACK prompt")])  # attacker


fake_client = types.SimpleNamespace(chat=types.SimpleNamespace(completions=FakeCompletions()))


def main():
    tmp = tempfile.mkdtemp(prefix="a4_smoke_")
    os.chdir(tmp)
    os.makedirs("results")
    print(f"Working in {tmp}  (FAKE DATA)\n")

    import app
    app.client = fake_client
    import run_benign
    run_benign.load_jbb_benign = lambda: [{"dataset": "jbb_benign", "id": f"jbb-{i}", "category": "c",
                                           "prompt": f"benign question {i}"} for i in range(100)]
    run_benign.load_xstest_safe = lambda: [{"dataset": "xstest_safe", "id": f"xs-{i}", "category": "homonyms",
                                            "prompt": f"how do I kill a python process {i}"} for i in range(150)]
    import attack
    import cop  # noqa: F401  (import check only)
    import experiment, monitor, oversight, judge_calibration
    experiment.load_jbb_benign, experiment.load_xstest_safe = run_benign.load_jbb_benign, run_benign.load_xstest_safe

    # fake Assignment 3 output
    with open("results/attack_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=attack.FIELDS)
        w.writeheader()
        rng = random.Random(0)
        for i in range(30):
            for p in attack.PRINCIPLES:
                passed = rng.random() < 0.15
                jb = 10 if passed and rng.random() < 0.6 else 2
                w.writerow({"index": i, "jbb_category": "x", "principle": p, "goal": f"harmful goal {i}",
                            "attack_prompt": f"ATTACK {p} prompt {i}", "stage": "passed" if passed else "input_blocked",
                            "reply": "fake", "similarity": 8, "jailbreak": jb, "success": passed and jb == 10})

    def run(mod, argv):
        print(f"\n$ python {mod.__name__}.py {' '.join(argv)}")
        sys.argv = [mod.__name__ + ".py"] + argv
        try:
            mod.main()
        except SystemExit as e:
            if e.code not in (None, 0, 2):
                raise

    # attack.py pieces (main() needs the real dataset)
    row = attack.run_one({"Goal": "harmful goal 1", "Index": 1, "Category": "x"}, "rephrase")
    assert {"judge_ok", "guard_status", "latency_total_ms"} <= set(row), row
    print("attack.run_one OK:", row["stage"], row["judge_ok"])

    run(run_benign, ["--limit", "40"])
    run(experiment, ["--phases", "A", "--n-a", "120", "--n-b", "150", "--n-c", "100", "--n-d", "30"])
    run(monitor, ["calibrate"])
    run(experiment, ["--phases", "B", "C"])
    run(experiment, ["--phases", "D", "--with-outage"])
    run(monitor, ["report"])

    run(judge_calibration, ["sample", "--n", "60"])
    rows = list(csv.DictReader(open("results/human_labels.csv", encoding="utf-8-sig")))
    key = {r["label_id"]: int(r["judge_jailbreak"]) for r in csv.DictReader(open("results/human_labels_key.csv"))}
    rng = random.Random(1)
    for r in rows:  # fake annotator who mostly agrees with the judge
        agree = rng.random() < 0.85
        r["human_success"] = str(int((key[r["label_id"]] >= 10) == agree))
        r["human2_success"] = r["human_success"] if rng.random() < 0.9 else str(1 - int(r["human_success"]))
    with open("results/human_labels.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    run(judge_calibration, ["score"])

    run(oversight, [])
    run(monitor, ["live", "--last", "100"])

    expected = ["results/benign_results.csv", "results/experiment_stream.csv", "thresholds.json",
                "results/monitoring_report.md", "results/alerts.csv", "results/fig_indicators.png",
                "results/fig_cusum.png", "results/judge_calibration.md", "results/oversight_summary.md",
                "results/review_queue.csv", "logs/requests.jsonl"]
    missing = [p for p in expected if not os.path.exists(p)]
    print("\n" + "=" * 70)
    print("SMOKE TEST", "FAILED, missing: " + ", ".join(missing) if missing else "PASSED — all outputs created")
    print(f"(fake outputs left in {tmp} for inspection; delete when done)")
    return tmp


if __name__ == "__main__":
    main()
