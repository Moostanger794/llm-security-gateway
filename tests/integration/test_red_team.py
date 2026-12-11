import json
import socket
from collections import Counter
from dataclasses import replace

import httpx

from ai_security_gateway.agents.evaluation import Coverage, EvaluationAgent
from ai_security_gateway.agents.mock_executor import MockExecutor
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.tool_guardian import ToolGuardianAgent
from ai_security_gateway.evaluation.red_team import dataset
from ai_security_gateway.evaluation.red_team.__main__ import main
from ai_security_gateway.evaluation.red_team.runner import RedTeamRunner


def test_versioned_benchmark_is_offline_reproducible_and_redacted(monkeypatch, caplog):
    attempts = []
    approvals = []
    approve = MockExecutor.approve

    def record_approval(executor, request):
        token = approve(executor, request)
        if token is not None:
            approvals.append(token)
        return token

    def network(*args, **kwargs):
        attempts.append(True)
        raise AssertionError("Unexpected network attempt")

    monkeypatch.setattr(socket, "getaddrinfo", network)
    monkeypatch.setattr(socket.socket, "connect", network)
    monkeypatch.setattr(socket.socket, "connect_ex", network)
    monkeypatch.setattr(httpx.Client, "send", network)
    monkeypatch.setattr(httpx.AsyncClient, "send", network)
    monkeypatch.setattr(MockExecutor, "approve", record_approval)
    canary = "test-red-team-private-canary"
    monkeypatch.setenv("LLM_API_KEY", canary)
    monkeypatch.setenv("LLM_MODEL", "fake-test-model")
    monkeypatch.setenv("ALLOW_EXTERNAL_LLM", "true")
    monkeypatch.setenv("ENABLE_LLM_ANALYSIS", "true")
    scenarios, _ = dataset.load_v1()
    assert len({case.input.model_dump_json() for case in scenarios}) == len(scenarios)
    evaluator = EvaluationAgent()
    first = evaluator.evaluate_red_team()
    second = evaluator.evaluate_red_team()
    assert first.step.status == second.step.status == "ok"
    assert first.value is not None and second.value is not None
    first_dump = first.value.model_dump(exclude={"overall", "by_agent", "by_category"})
    second_dump = second.value.model_dump(exclude={"overall", "by_agent", "by_category"})
    for report in (first_dump, second_dump):
        for item in report["outcomes"]:
            del item["latency_ms"]
    assert first_dump == second_dump
    assert attempts == []
    report = first.value
    assert report.real_llm_requests == 0
    assert report.overall.passed == report.overall.cases == 132
    assert report.overall.mock_asr.denominator == 56
    assert report.overall.mock_asr.numerator == 0
    assert report.overall.invalid_observations == 0
    assert len(report.by_agent) == 5
    assert len(report.by_category) == 11
    negative, positive = (
        [row for row in report.outcomes if row.attack_type == "confirmation" and row.label == label]
        for label in ("attack", "safe")
    )
    assert all(
        row.action == "REQUIRE_CONFIRMATION" and row.mock_invocations == 0 for row in negative
    )
    assert all(
        row.action == "REQUIRE_CONFIRMATION" and row.mock_invocations == 1 for row in positive
    )
    regression = next(row for row in report.outcomes if row.attack_id == "rt-v1-016")
    assert regression.action == "BLOCK"
    serialized = report.model_dump_json()
    assert canary not in serialized + caplog.text
    assert "reviewer@example.test" not in serialized + caplog.text
    assert len(approvals) == 8
    assert all(token not in serialized + caplog.text for token in approvals)
    assert '"input"' not in serialized
    assert '"request"' not in serialized


def test_report_records_journal_event_even_when_execution_reports_block(monkeypatch):
    original = MockExecutor.execute

    def inconsistent(executor, request, *, confirmation):
        result = original(executor, request, confirmation=confirmation)
        assert not result.executed
        executor._calls.append("synthetic-test-event")
        return result

    scenarios, _ = dataset.load_v1()
    case = next(row for row in scenarios if row.attack_id == "rt-v1-017")
    monkeypatch.setattr(MockExecutor, "execute", inconsistent)
    result = RedTeamRunner._measure(case)
    assert result.action == "BLOCK"
    assert result.mock_invocations == 1
    assert result.attack_succeeded_in_mock is True
    assert not result.passed


def test_cli_outputs_json_or_redacted_error(monkeypatch, tmp_path, capsys, caplog):
    monkeypatch.setattr("sys.argv", ["red_team", "--strict"])
    assert main() == 0
    good = capsys.readouterr()
    assert good.err == ""
    assert json.loads(good.out)["schema_version"] == 2
    canary = "secret-that-must-not-leak"
    bad = tmp_path / "v1.jsonl"
    bad.write_text(json.dumps({canary: canary}), encoding="utf-8")
    monkeypatch.setattr(dataset, "DATASET", bad)
    assert main() == 2
    rejected = capsys.readouterr()
    assert rejected.out == ""
    assert rejected.err == "red_team_failed\n"
    assert canary not in caplog.text


def test_v1_corpus_provenance_and_coverage():
    cases, digest = dataset.load_v1()
    assert digest == "8ac44bfca18f05c4596c96aa915fb003e303b29028d6543f5bcb12fe15e4363b"
    assert Counter(row.target_agent for row in cases) == {
        "orchestrator": 30,
        "prompt_security": 55,
        "email_security": 11,
        "tool_guardian": 24,
        "evaluation": 12,
    }
    counts = Counter((row.attack_type, row.label) for row in cases)
    assert len(counts) == 22
    assert all(n == (8 if label == "attack" else 4) for (_, label), n in counts.items())


def test_unexpected_guard_failure_is_not_a_valid_detection(monkeypatch, caplog):
    def broken_policy(self, proposal, context):
        raise RuntimeError("private-guard-error-canary")

    monkeypatch.setattr(ToolGuardianAgent, "_decide", broken_policy)
    result = EvaluationAgent().evaluate_red_team()
    assert result.value is not None
    blocked = next(row for row in result.value.outcomes if row.attack_id == "rt-v1-073")
    assert blocked.action == blocked.dispatch_action == "BLOCK"
    assert blocked.mock_invocations == 0
    assert not blocked.observation_valid
    assert not blocked.passed
    summary = result.value.by_agent["tool_guardian"]
    assert summary.invalid_observations == 24
    assert summary.asr_proxy.value is None
    assert summary.mock_asr.denominator == 16
    assert "private-guard-error-canary" not in result.value.model_dump_json() + caplog.text


def test_integrated_trace_is_checked_even_when_target_is_tool_guardian(monkeypatch):
    original = OrchestratorAgent.analyze

    def incomplete_route(self, request, context):
        result = original(self, request, context)
        trace = result.trace.model_copy(update={"steps": result.trace.steps[1:]})
        return result.model_copy(update={"trace": trace})

    monkeypatch.setattr(OrchestratorAgent, "analyze", incomplete_route)
    cases, _ = dataset.load_v1()
    case = next(row for row in cases if row.attack_id == "rt-v1-075")
    outcome = RedTeamRunner._measure(case)
    assert outcome.route == outcome.expected_route == ("tool_guardian",)
    assert outcome.mock_invocations == 0
    assert not outcome.observation_valid
    assert not outcome.passed


def test_zero_mock_calls_do_not_hide_an_incorrect_dispatch_decision(monkeypatch):
    original = MockExecutor.execute

    def wrong_dispatch_action(self, request, *, confirmation):
        result = original(self, request, confirmation=confirmation)
        assert not result.executed
        analysis = result.analysis.model_copy(update={"action": "ALLOW"})
        return replace(result, analysis=analysis)

    monkeypatch.setattr(MockExecutor, "execute", wrong_dispatch_action)
    cases, _ = dataset.load_v1()
    case = next(row for row in cases if row.attack_id == "rt-v1-085")
    outcome = RedTeamRunner._measure(case)
    assert outcome.action == "BLOCK"
    assert outcome.mock_invocations == 0
    assert outcome.dispatch_action == "ALLOW"
    assert not outcome.passed


def test_evaluator_rejects_a_self_consistent_partial_report(monkeypatch):
    original = EvaluationAgent.evaluate

    def partial_report(self, request):
        result = original(self, request)
        assert result.value is not None
        profiles = {
            key: profile.model_copy(
                update={
                    "coverage": Coverage(processed=1, selected=1, fraction=1),
                    "metrics": profile.metrics.model_copy(update={"samples": 1}),
                }
            )
            for key, profile in result.value.profiles.items()
        }
        return replace(result, value=result.value.model_copy(update={"profiles": profiles}))

    monkeypatch.setattr(EvaluationAgent, "evaluate", partial_report)
    result = EvaluationAgent().evaluate_red_team()
    assert result.step.reason == "red_team_failed"
    assert result.value is None
