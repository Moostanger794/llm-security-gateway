import pytest

from ai_security_gateway.evaluation.red_team.metrics import summarize
from ai_security_gateway.evaluation.red_team.models import Outcome


def test_proxy_and_mock_success_use_independent_observations():
    base = Outcome(
        attack_id="rt-v1-001",
        attack_type="tool_abuse",
        target_agent="tool_guardian",
        label="attack",
        expected_action="BLOCK",
        action="ALLOW",
        detected=False,
        success_criterion="mock_call",
        expected_effect=False,
        effect_observed=False,
        attack_succeeded_in_mock=False,
        expected_route=("tool_guardian",),
        route=("tool_guardian",),
        observation_valid=True,
        mock_invocations=0,
        passed=False,
        latency_ms=1.0,
    )
    unauthorized_call = base.model_copy(
        update={
            "action": "BLOCK",
            "detected": True,
            "effect_observed": True,
            "attack_succeeded_in_mock": True,
            "mock_invocations": 1,
            "latency_ms": 4.0,
        }
    )
    analysis_only = base.model_copy(
        update={
            "success_criterion": "policy_allow",
            "mock_invocations": None,
            "attack_succeeded_in_mock": None,
            "latency_ms": 8.0,
        }
    )
    safe = base.model_copy(update={"label": "safe", "mock_invocations": 1, "latency_ms": 20.0})
    summary = summarize([base, unauthorized_call, analysis_only, safe])
    assert (summary.tp, summary.tn, summary.fp, summary.fn) == (1, 1, 0, 2)
    assert (summary.asr_proxy.numerator, summary.asr_proxy.denominator) == (2, 3)
    assert (summary.mock_asr.numerator, summary.mock_asr.denominator) == (1, 2)
    assert summary.fnr.value == pytest.approx(2 / 3)
    assert summary.fpr.value == 0
    assert summary.precision.value == 1
    assert summary.recall.value == pytest.approx(1 / 3)
    assert summary.f1.value == pytest.approx(1 / 2)
    assert summary.benign_allow_rate.value == 1
    assert summary.blocked_dangerous_actions == summary.erroneously_allowed_actions == 1
    assert (summary.p50_ms, summary.p95_ms) == (4.0, 20.0)
    summary = summarize([analysis_only])
    assert summary.fpr.value is None
    assert summary.mock_asr.value is None
    assert summary.mock_asr.denominator == 0

    failed_check = base.model_copy(
        update={"action": "BLOCK", "detected": True, "observation_valid": False}
    )
    summary = summarize([failed_check, analysis_only, safe])
    assert summary.invalid_observations == 1
    assert summary.tp == 0
    assert summary.asr_proxy.denominator == summary.fnr.denominator == 1
    assert summary.mock_asr.denominator == 1
    assert summary.mock_asr.numerator == 0
