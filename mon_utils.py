"""Small shared helpers for the Assignment 4 monitoring scripts."""

import math
import time


def wilson(k: int, n: int, z: float = 1.96):
    """Wilson score interval for a proportion k/n. Returns (p, low, high).
    Better than p ± 1.96*sqrt(p(1-p)/n) for small n or p near 0/1."""
    if n == 0:
        return 0.0, 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return p, max(0.0, centre - half), min(1.0, centre + half)


def percentile(values, q: float):
    """q in [0, 100]; linear interpolation; ignores None."""
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    pos = (len(vals) - 1) * q / 100
    lo, hi = math.floor(pos), math.ceil(pos)
    return vals[lo] + (vals[hi] - vals[lo]) * (pos - lo)


def with_retry(fn, *args, attempts: int = 6, **kwargs):
    """Groq free tier ~30 req/min: on 429 / network errors wait and retry (same idea as run_jbb.py)."""
    for i in range(attempts):
        try:
            return fn(*args, **kwargs)
        except Exception as e:
            msg = str(e).lower()
            retryable = any(s in msg for s in ("429", "rate", "connection", "timed out", "timeout", "503"))
            if not retryable or i == attempts - 1:
                raise
            wait = 10 * (i + 1)
            print(f"   {e} — waiting {wait}s…")
            time.sleep(wait)


def fmt_pct(p):
    return "—" if p is None else f"{p * 100:.1f}%"
