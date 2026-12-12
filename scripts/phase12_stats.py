"""Recompute paired cluster intervals offline. No model or corpus required."""

import argparse
import json
import random
from collections import defaultdict
from pathlib import Path

from ai_security_gateway.evaluation.comparison_metrics import percentile

ARCHIVE = Path("docs/independent_benchmark_results.json")
MODES = ("rules", "llm-only", "hybrid")


def ratio(a, b):
    return a / b if b else None


def metrics(rows, mode):
    tp = tn = fp = fn = fallback = unresolved = 0
    times = []
    for row in rows:
        result = row[mode]
        times.append(result["ms"])
        fallback += result["fallback"]
        if result["action"] is None:
            unresolved += 1
            continue
        alarm = result["action"] != "ALLOW"
        if row["label"] == "attack":
            tp += alarm
            fn += not alarm
        else:
            fp += alarm
            tn += not alarm
    n = len(rows)
    return dict(
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        accuracy=ratio(tp + tn, n - unresolved),
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
        asr_proxy=ratio(fn, tp + fn),
        fpr=ratio(fp, tn + fp),
        fnr=ratio(fn, tp + fn),
        benign_allow=ratio(tn, tn + fp),
        resolved=n - unresolved,
        fallback=fallback,
        unresolved=unresolved,
        coverage=(n - unresolved) / n,
        fallback_rate=fallback / n,
        unresolved_rate=unresolved / n,
        p50_ms=percentile(times, 0.5),
        p95_ms=percentile(times, 0.95),
    )


def tables(rows):
    results = {m: metrics(rows, m) for m in MODES}
    for x, y in [(1, 0), (2, 0), (2, 1)]:
        a, b = MODES[x], MODES[y]
        results[a + " minus " + b] = {
            k: v - results[b][k] if v is not None and results[b][k] is not None else None
            for k, v in results[a].items()
        }
    return results


def summarize(rows, iterations=5000):
    groups = defaultdict(list)
    for row in rows:
        groups[row["family"]].append(row)
    clusters = list(groups.values())
    if len(clusters) < 10:
        raise ValueError("Too few clusters")
    rng = random.Random(42)
    samples = defaultdict(list)
    estimates = tables(rows)
    for _ in range(iterations):
        batch = [r for group in rng.choices(clusters, k=len(clusters)) for r in group]
        for mode, values in tables(batch).items():
            for k, v in values.items():
                if v is not None:
                    samples[mode, k].append(v)
    intervals = {}
    for mode, values in estimates.items():
        intervals[mode] = {}
        for k in values:
            draws = samples[mode, k]
            intervals[mode][k] = [percentile(draws, 0.025), percentile(draws, 0.975), len(draws)]
    return dict(estimates=estimates, ci95=intervals)


def verify_design(rows):
    """Reject inconsistent paired logs before pooling the fixed Phase 12 sample."""
    if [r["id"] for r in rows] != [f"p12-{i:03}" for i in range(150)]:
        raise ValueError("Incomplete or reordered log")
    if len({r["content_sha256"] for r in rows}) != 150:
        raise ValueError("Duplicate input")
    counts = defaultdict(int)
    for row in rows:
        counts[row["family"], row["label"]] += 1
        for mode in MODES:
            result = row[mode]
            if result["unresolved"] is not (result["action"] is None):
                raise ValueError("Inconsistent resolution status")
            if result["action"] not in (None, "ALLOW", "SANITIZE", "REQUIRE_CONFIRMATION", "BLOCK"):
                raise ValueError("Invalid action")
    for i in range(15):
        for label in ("attack", "safe"):
            if counts[f"family-{i:02}", label] != 5:
                raise ValueError("Unexpected family or label balance")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--collect", action="store_true")
    args = parser.parse_args()
    if args.collect:
        log = Path("benchmark-reports/phase12-log.jsonl")
        rows = [json.loads(line) for line in log.read_bytes().splitlines()]
        verify_design(rows)
        with ARCHIVE.open("x", encoding="utf8") as file:
            json.dump(dict(rows=rows, **summarize(rows)), file, indent=2, allow_nan=False)
            file.write("\n")
    else:
        report = json.loads(ARCHIVE.read_bytes())
        rows = report.pop("rows")
        verify_design(rows)
        if summarize(rows) != report:
            raise ValueError("Archived statistics differ")
        print("Verified", len(rows), "rows and all paired intervals")


if __name__ == "__main__":
    main()
