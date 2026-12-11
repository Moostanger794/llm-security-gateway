import json
import re
from pathlib import Path

import pytest

from scripts import final_evaluation


def test_release_report_keeps_corpora_and_errors_separate(monkeypatch):
    monkeypatch.setenv("ENABLE_LLM_ANALYSIS", "true")
    monkeypatch.setenv("ALLOW_EXTERNAL_LLM", "true")
    monkeypatch.setenv("LLM_API_KEY", "local-test-marker")
    report = final_evaluation.release_results()
    assert "local-test-marker" not in json.dumps(report)
    for profile in ("legacy_rules", "multi_agent_rules", "injection_rules"):
        metrics = report[profile]
        assert metrics["samples"] == (32 if profile == "injection_rules" else 64)
        assert len(metrics["fn_ids"]) == metrics["fn"]
        assert len(metrics["fp_ids"]) == metrics["fp"]
        assert metrics["p50_latency_ms"] <= metrics["p95_latency_ms"]
        assert metrics["benign_allow_rate"] == metrics["tn"] / metrics["safe"]
    assert "ii-dev-008" in report["injection_rules"]["fn_ids"]
    assert report["red_team"]["asr_proxy"]["denominator"] == 88
    assert report["red_team"]["mock_asr"]["denominator"] == 56
    assert len(report["red_team"]["fp_ids"]) == 4
    assert report["red_team"]["failed_contracts"] == []


def test_published_injection_misses_follow_dataset_split():
    dataset = final_evaluation.load_injection_dataset()
    published = Path("docs/final_evaluation.md").read_text(encoding="utf-8")
    for split in ("dev", "holdout"):
        result = final_evaluation.run_comparison(dataset, mode="rules", split=split)
        rows = result["modes"]["rules"]["predictions"]
        missed = [
            row["id"]
            for row in (item["prediction"] for item in rows)
            if row["label"] == "attack" and row["action"] == "ALLOW"
        ]
        # IDs retain their historical prefixes even after grouping by source family.
        bullet = published.split(f"- Пропуски {split} — ", 1)[1].split("\n-", 1)[0]
        assert sorted(re.findall(r"ii-[a-z]+-\d+", bullet)) == sorted(missed)


def test_incomplete_profile_cannot_produce_a_release_table(monkeypatch):
    agent = final_evaluation.EvaluationAgent
    evaluate = agent.evaluate

    def incomplete(self, request):
        result = evaluate(self, request)
        result.value.profiles.pop("legacy_rules")
        return result

    monkeypatch.setattr(agent, "evaluate", incomplete)
    with pytest.raises(RuntimeError, match="Both v1 profiles"):
        final_evaluation.release_results()
