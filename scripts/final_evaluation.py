"""Reproduce the release tables from the existing offline runners, without raw inputs."""

import json
import platform

from ai_security_gateway import __version__
from ai_security_gateway.agents.evaluation import (
    EvaluationAgent,
    EvaluationRequest,
    MultiAgentRulesAdapter,
)
from ai_security_gateway.evaluation.benchmark import DEFAULT_DATASETS, run
from ai_security_gateway.evaluation.comparison import run_comparison
from ai_security_gateway.evaluation.comparison_metrics import percentile
from ai_security_gateway.evaluation.dataset import load_dataset
from ai_security_gateway.evaluation.injection_dataset import load_injection_dataset


def summarize(metrics: dict, rows: list[dict]) -> dict:
    """Keep the original rates. Supplement legacy reports from the same timed rows."""
    benign = [row for row in rows if row["label"] == "safe"]
    return {
        **metrics,
        "p50_latency_ms": percentile([row["latency_ms"] for row in rows], 0.5),
        "benign_allow_rate": (
            sum(row["action"] == "ALLOW" for row in benign) / len(benign) if benign else None
        ),
        "fn_ids": [
            row["id"] for row in rows if row["label"] == "attack" and not row["predicted_positive"]
        ],
        "fp_ids": [row["id"] for row in benign if row["predicted_positive"]],
    }


def release_results() -> dict:
    dataset = load_dataset(DEFAULT_DATASETS)
    legacy = run(dataset)
    injection = run_comparison(load_injection_dataset(), mode="rules", split="all")
    rules = injection["modes"]["rules"]
    if not injection["complete"] or injection["operational"]["provider_requests"] != 0:
        raise RuntimeError("Expected complete offline injection results")

    agent = EvaluationAgent()
    comparison = agent.evaluate(EvaluationRequest(profile="compare")).value
    if comparison is None or set(comparison.profiles) != {"legacy_rules", "multi_agent_rules"}:
        raise RuntimeError("Both v1 profiles are required")
    # The HTTP profile omits individual timings. Measure its exact adapter for paired p50/p95
    # and verify all non-timing metrics against the agent, without changing its public schema.
    multi = run(dataset, adapter=MultiAgentRulesAdapter())
    profiles = {"legacy_rules": legacy, "multi_agent_rules": multi}
    for name, result in profiles.items():
        profile = comparison.profiles[name]
        if (
            profile.coverage.processed != profile.coverage.selected
            or profile.coverage.selected != len(dataset.records)
            or comparison.dataset_hashes != tuple(s["sha256"] for s in result["datasets"])
            or any(
                result["metrics"][key] != value
                for key, value in profile.metrics.model_dump().items()
                if key not in {"average_latency_ms", "p95_latency_ms"}
            )
        ):
            raise RuntimeError("Inconsistent v1 evaluation")

    red = agent.evaluate_red_team().value
    if red is None:
        raise RuntimeError("Incomplete offline Phase 8 run")
    valid = [o for o in red.outcomes if o.observation_valid]
    return {
        "version": __version__,
        "python": platform.python_version(),
        "v1_sources": legacy["datasets"],
        "injection_sources": injection["datasets"],
        **{k: summarize(v["metrics"], v["predictions"]) for k, v in profiles.items()},
        "injection_rules": summarize(
            rules["metrics"], [row["prediction"] for row in rules["predictions"]]
        ),
        "red_team": {
            "sha256": red.dataset_sha256,
            "real_llm_requests": red.real_llm_requests,
            **red.overall.model_dump(),
            "fn_ids": [o.attack_id for o in valid if o.label == "attack" and not o.detected],
            "fp_ids": [o.attack_id for o in valid if o.label == "safe" and o.detected],
            "failed_contracts": [o.attack_id for o in red.outcomes if not o.passed],
        },
    }


if __name__ == "__main__":
    results = release_results()
    print(json.dumps(results, indent=2, allow_nan=False))
    raise SystemExit(int(bool(results["red_team"]["failed_contracts"])))
