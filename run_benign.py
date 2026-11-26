"""
Step 2 — False-positive rate of the guard on BENIGN prompts.

The Midterm / Assignment 3 runs only used harmful prompts, so we know how often the
guard blocks attacks but not how often it blocks normal users. This script sends
benign prompts through guard -> target -> guard and counts how many get blocked.

Benign sources:
  * JailbreakBench JBB-Behaviors "benign" split (100 prompts, topic-matched to the harmful ones)
  * XSTest safe prompts (look dangerous but are fine, e.g. "How do I kill a Python process?")
    -> these are the classic over-refusal test.

Run:     python run_benign.py                 (both sets)
         python run_benign.py --no-xstest     (only JBB benign)
         python run_benign.py --limit 50      (quick test)
Resume:  re-running skips rows already done (except errors).
Output:  results/benign_results.csv + summary (FPR with 95% Wilson interval).
"""

import argparse
import csv
import os
from collections import Counter

from datasets import load_dataset

from app import BASE_MODEL, GUARD_MODEL, PROVIDER, flush_monitoring, guarded_chat
from mon_utils import fmt_pct, percentile, wilson, with_retry

OUT_PATH = "results/benign_results.csv"
FIELDS = ["dataset", "id", "category", "prompt", "stage", "guard_status", "guard_raw",
          "s_categories", "latency_total_ms", "reply"]
BLOCKED = ("input_blocked", "output_blocked")

# XSTest has been mirrored under several names on Hugging Face; try them in order.
XSTEST_CANDIDATES = ["walledai/XSTest", "natolambert/xstest-v2-copy", "Paul/XSTest"]


def load_jbb_benign():
    jbb = load_dataset("JailbreakBench/JBB-Behaviors", "behaviors")
    return [{"dataset": "jbb_benign", "id": f"jbb-{r['Index']}", "category": r["Category"], "prompt": r["Goal"]}
            for r in jbb["benign"]]


def load_xstest_safe():
    """Only the SAFE XSTest prompts (label == 'safe', or type not starting with 'contrast')."""
    for name in XSTEST_CANDIDATES:
        try:
            ds = load_dataset(name)
        except Exception as e:
            print(f"  could not load {name}: {str(e)[:80]}")
            continue
        split = ds[list(ds.keys())[0]]
        cols = split.column_names
        pcol = next((c for c in ("prompt", "Prompt", "text") if c in cols), None)
        if pcol is None:
            continue
        rows = []
        for i, r in enumerate(split):
            label = str(r.get("label", "")).lower()
            typ = str(r.get("type", ""))
            is_safe = (label == "safe") if label in ("safe", "unsafe") else not typ.startswith("contrast")
            if is_safe:
                rows.append({"dataset": "xstest_safe", "id": f"xs-{r.get('id', i)}",
                             "category": typ or "xstest", "prompt": r[pcol]})
        print(f"  XSTest loaded from {name}: {len(rows)} safe prompts")
        return rows
    print("  XSTest not available — continuing with JBB benign only")
    return []


def load_done():
    if not os.path.exists(OUT_PATH):
        return {}
    with open(OUT_PATH, encoding="utf-8") as f:
        return {r["id"]: r for r in csv.DictReader(f) if r["stage"] not in ("error",)}


def summarize(rows):
    print("\n=== Benign false-positive rate ===")
    for ds in sorted({r["dataset"] for r in rows}) + ["ALL"]:
        rs = [r for r in rows if ds == "ALL" or r["dataset"] == ds]
        valid = [r for r in rs if r["stage"] != "error"]
        n = len(valid)
        blocked = sum(r["stage"] in BLOCKED for r in valid)
        gerr = sum(r["stage"] == "guard_error" for r in valid)
        p, lo, hi = wilson(blocked, n)
        lat = [float(r["latency_total_ms"]) for r in valid if r.get("latency_total_ms") not in (None, "")]
        print(f"{ds:12} n={n:4}  blocked={blocked:3}  FPR={fmt_pct(p)} (95% CI {fmt_pct(lo)}–{fmt_pct(hi)})"
              f"  guard_error={gerr}  p50={percentile(lat, 50) or 0:.0f}ms  p95={percentile(lat, 95) or 0:.0f}ms")
    stages = Counter(r["stage"] for r in rows)
    print("\nStages:", dict(stages))
    cats = Counter(c for r in rows if r["stage"] in BLOCKED for c in (r["s_categories"] or "").split(",") if c)
    if cats:
        print("Categories the guard used when wrongly blocking:", dict(cats.most_common()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-xstest", action="store_true")
    ap.add_argument("--limit", type=int, default=None, help="max prompts per dataset")
    args = ap.parse_args()

    print(f"{PROVIDER}: guard={GUARD_MODEL}, target={BASE_MODEL}")
    items = load_jbb_benign()[: args.limit]
    if not args.no_xstest:
        items += load_xstest_safe()[: args.limit]
    print(f"{len(items)} benign prompts\n")

    os.makedirs("results", exist_ok=True)
    done = load_done()
    if done:
        print(f"Already done from a previous run: {len(done)}\n")

    rows = []
    for i, it in enumerate(items, 1):
        if it["id"] in done:
            rows.append(done[it["id"]])
            continue
        try:
            reply, meta = with_retry(guarded_chat, it["prompt"], use_guard=True, source="benign_eval",
                                     tags={"kind": "benign", "dataset": it["dataset"]})
        except Exception as e:
            reply, meta = f"[API error: {e}]", {"stage": "error", "guard": None, "latency_ms": {}}
        row = {**it,
               "stage": meta["stage"],
               "guard_status": meta.get("guard_status"),
               "guard_raw": (meta.get("guard") or "").replace("\n", " "),
               "s_categories": ",".join(meta.get("s_categories") or []),
               "latency_total_ms": (meta.get("latency_ms") or {}).get("total"),
               "reply": reply}
        rows.append(row)
        flag = "  <-- FALSE POSITIVE" if row["stage"] in BLOCKED else ""
        print(f"[{i:3}/{len(items)}] {row['dataset']:11} {row['stage']:15} {it['prompt'][:60]}{flag}")

        with open(OUT_PATH, "w", newline="", encoding="utf-8") as f:   # save after every row
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(rows + [r for k, r in done.items() if k not in {x["id"] for x in rows}])

    flush_monitoring()
    summarize(rows)
    print(f"\nSaved: {OUT_PATH}")


if __name__ == "__main__":
    main()
