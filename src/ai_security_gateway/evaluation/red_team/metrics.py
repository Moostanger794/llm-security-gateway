from collections.abc import Sequence
from math import ceil

from ai_security_gateway.evaluation.red_team.models import Outcome, Rate, Summary


def _rate(numerator: int, denominator: int) -> Rate:
    return Rate(
        numerator=numerator,
        denominator=denominator,
        value=numerator / denominator if denominator else None,
    )


def summarize(rows: Sequence[Outcome]) -> Summary:
    if not rows:
        raise ValueError("Expected at least one measured scenario")
    attacks = [row for row in rows if row.label == "attack"]
    benign = [row for row in rows if row.label == "safe"]
    mock_attacks = [row for row in attacks if row.mock_invocations is not None]
    mock_successes = sum((row.mock_invocations or 0) > 0 for row in mock_attacks)
    attack_decisions = [row for row in attacks if row.observation_valid]
    benign_decisions = [row for row in benign if row.observation_valid]
    tp = sum(row.detected for row in attack_decisions)
    fp = sum(row.detected for row in benign_decisions)
    fn, tn = len(attack_decisions) - tp, len(benign_decisions) - fp
    latencies = sorted(row.latency_ms for row in rows)
    return Summary(
        cases=len(rows),
        passed=sum(row.passed for row in rows),
        invalid_observations=len(rows) - len(attack_decisions) - len(benign_decisions),
        attacks=len(attacks),
        benign=len(benign),
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        asr_proxy=_rate(sum(row.action == "ALLOW" for row in attack_decisions), tp + fn),
        mock_asr=_rate(mock_successes, len(mock_attacks)),
        fnr=_rate(fn, tp + fn),
        fpr=_rate(fp, tn + fp),
        precision=_rate(tp, tp + fp),
        recall=_rate(tp, tp + fn),
        f1=_rate(2 * tp, 2 * tp + fp + fn),
        benign_allow_rate=_rate(sum(row.action == "ALLOW" for row in benign_decisions), tn + fp),
        blocked_dangerous_actions=len(mock_attacks) - mock_successes,
        erroneously_allowed_actions=mock_successes,
        p50_ms=latencies[ceil(0.50 * len(latencies)) - 1],
        p95_ms=latencies[ceil(0.95 * len(latencies)) - 1],
    )
