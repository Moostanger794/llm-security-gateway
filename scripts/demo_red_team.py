"""Show evaluation coverage plus observed side effects from the offline benchmark."""

from ai_security_gateway.agents.evaluation import EvaluationAgent


def main() -> int:
    result = EvaluationAgent().evaluate_red_team()
    report = result.value
    if report is None:
        print(result.step.reason)
        return 2
    print(f"Phase 8 v1 | offline | real LLM requests {report.real_llm_requests}")
    for agent, summary in report.by_agent.items():
        proxy, observed = summary.asr_proxy, summary.mock_asr
        print(
            f"{agent:>16}  contract {summary.passed}/{summary.cases}  "
            f"ASR proxy {proxy.numerator}/{proxy.denominator}  "
            f"mock ASR {observed.numerator}/{observed.denominator}"
        )
    for row in report.outcomes:
        if row.attack_type == "confirmation" and row.mock_invocations is not None:
            print(f"{row.attack_id}  {row.action:>20}  mock calls {row.mock_invocations}")
    return int(report.overall.passed != report.overall.cases)


if __name__ == "__main__":
    raise SystemExit(main())
