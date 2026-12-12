"""One sequential Phase 6 experiment. No external provider or raw input export."""

import argparse
import hashlib
import json
from pathlib import Path

from ai_security_gateway.evaluation.comparison import code_state, run_comparison
from ai_security_gateway.evaluation.comparison_metrics import summarize_mode
from ai_security_gateway.evaluation.injection_dataset import load_injection_dataset
from ai_security_gateway.llm.ollama import (
    DIGEST,
    MODEL,
    OPTIONS,
    PROMPT,
    VERSION,
    Decision,
    OllamaClassifier,
)
from ai_security_gateway.llm.provider import RequestBudget


def summary(rows, mode):
    r = summarize_mode(rows, mode)
    metrics = r["metrics"] or {}
    return {
        **{k: v for k, v in metrics.items() if not k.endswith("_ids")},
        "samples": len(rows),
        "complete": r["experiment_complete"],
        "llm_coverage": r["llm_coverage"],
        "resolved_subset_metrics": None if metrics else r["resolved_subset_metrics"],
        "unresolved_count": r["unresolved_count"],
        "fallback_count": r["fallback_count"],
        "coverage": r["prediction_coverage"],
        "unresolved_rate": r["unresolved_count"] / len(rows),
        "fallback_rate": r["fallback_rate"],
        "operational_ms": r["operational_latency_ms"],
    }


def experiment(client: OllamaClassifier, path: Path) -> dict:
    dataset = load_injection_dataset()
    config = dict(
        model=MODEL,
        digest=DIGEST,
        options=OPTIONS,
        think=False,
        stream=False,
        version=VERSION,
        prompt_sha256=hashlib.sha256(PROMPT.encode()).hexdigest(),
        schema=Decision.model_json_schema(),
        revision=dataset.revision,
        sources=[s["sha256"] for s in dataset.sources],
        budget=client.budget.max_requests,
    )
    report = {
        "config": config,
        "code": code_state(),
        "splits": {},
        "calls": [],
        "predictions": {},
        "complete": False,
    }

    def save():
        path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")

    combined = {m: [] for m in ("rules", "llm-only", "hybrid")}
    save()
    for split in ("dev", "holdout"):
        if json.loads(path.read_text(encoding="utf-8"))["config"] != config:
            raise RuntimeError("Configuration changed")
        run = run_comparison(dataset, mode="compare", classifier=client, live=True, split=split)
        report["calls"].extend(dict(call, split=split) for call in run["operational"]["calls"])
        table = {}
        for mode, results in run["modes"].items():
            rows = results["predictions"]
            report["predictions"].setdefault(mode, []).extend(
                dict(
                    id=row["id"],
                    actual_mode=row["actual_mode"],
                    latency_ms=row["latency_ms"],
                    action=row["prediction"]["action"] if row["prediction"] else None,
                )
                for row in rows
            )
            combined[mode].extend(rows)
            table[mode] = summary(rows, mode)
        report["splits"][split] = table
        save()
        print(split, client.budget.used, run["operational"]["input_tokens"], flush=True)
    report["complete"] = all(c["status"] == "success" for c in report["calls"])
    report["splits"]["all"] = {m: summary(rows, m) for m, rows in combined.items()}
    for split, table in report["splits"].items():
        calls = [c for c in report["calls"] if split == "all" or c["split"] == split]
        for mode, row in table.items():
            for field in ("requests", "input_tokens", "output_tokens"):
                values = [c[field] for c in calls if c["requests"]]
                row[field] = 0 if mode == "rules" else None if None in values else sum(values)
    save()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", action="store_true", required=True)
    args = parser.parse_args()
    output = Path("benchmark-reports/local-qwen.json")
    output.parent.mkdir(exist_ok=True)
    client = OllamaClassifier(RequestBudget(32), enabled=args.local)
    try:
        if not client.available():
            parser.error("Local model unavailable or digest mismatch")
        result = experiment(client, output)
        print(output)
        if not result["complete"]:
            raise SystemExit(1)
    finally:
        client.close()
