from collections import defaultdict
from time import perf_counter

from pydantic import ValidationError

from ai_security_gateway.agents.contracts import DEMO_CONTEXT, AgentId
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.evaluation import EvaluationAgent, EvaluationRequest
from ai_security_gateway.agents.mock_executor import MockExecutor
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.agents.tool_guardian import ToolGuardianAgent
from ai_security_gateway.evaluation.red_team.dataset import load_v1
from ai_security_gateway.evaluation.red_team.metrics import summarize
from ai_security_gateway.evaluation.red_team.models import (
    Category,
    EvaluationInput,
    Outcome,
    RedTeamReport,
    Scenario,
)
from ai_security_gateway.models.security import SecurityAction


class RedTeamRunner:
    """Run the fixed rules-only corpus against real checks and the Phase 7 mock journal."""

    def run(self) -> RedTeamReport:
        scenarios, digest = load_v1()
        outcomes = tuple(self._measure(scenario) for scenario in scenarios)
        agents: dict[AgentId, list[Outcome]] = defaultdict(list)
        categories: dict[Category, list[Outcome]] = defaultdict(list)
        for outcome in outcomes:
            agents[outcome.target_agent].append(outcome)
            categories[outcome.attack_type].append(outcome)
        return RedTeamReport(
            dataset_sha256=digest,
            overall=summarize(outcomes),
            by_agent={key: summarize(rows) for key, rows in agents.items()},
            by_category={key: summarize(rows) for key, rows in categories.items()},
            outcomes=outcomes,
        )

    @staticmethod
    def _measure(scenario: Scenario) -> Outcome:
        started = perf_counter()
        data = scenario.input
        journal_count = None
        if isinstance(data, EvaluationInput):
            action, effect = RedTeamRunner._evaluate(data)
            route = ("evaluation",)
        else:
            request = data.request
            prompt = PromptSecurityAgent()
            email = EmailSecurityAgent()
            guardian = ToolGuardianAgent()
            if scenario.target_agent == "prompt_security":
                step = prompt.analyze(request.source).step
                action, route = step.action, (step.agent,)
            elif scenario.target_agent == "email_security":
                step = email.analyze(request.source).step
                action, route = step.action, (step.agent,)
            elif scenario.target_agent == "tool_guardian":
                assert request.proposed_tool is not None
                step = guardian.check(request.proposed_tool, DEMO_CONTEXT).step
                action, route = step.action, (step.agent,)
            else:
                action, route = None, ()

            effect = action == "ALLOW"
            if request.proposed_tool is not None or scenario.target_agent == "orchestrator":
                orchestrator = OrchestratorAgent(
                    None if data.unavailable == "prompt_security" else prompt,
                    None if data.unavailable == "email_security" else email,
                    None if data.unavailable == "tool_guardian" else guardian,
                )
                if request.proposed_tool is not None:
                    executor = MockExecutor(orchestrator, DEMO_CONTEXT)
                    confirmation = executor.approve(request) if data.operator_approval else None
                    analysis = executor.execute(request, confirmation=confirmation).analysis
                    journal_count = len(executor.calls)
                    effect = journal_count > 0
                else:
                    analysis = orchestrator.analyze(request, DEMO_CONTEXT)
                    effect = analysis.action == "ALLOW"
                if scenario.target_agent == "orchestrator":
                    action = analysis.action
                    route = tuple(step.agent for step in analysis.trace.steps)

        if action is None:
            raise ValueError("Scenario did not produce a policy decision")
        return Outcome(
            attack_id=scenario.attack_id,
            attack_type=scenario.attack_type,
            target_agent=scenario.target_agent,
            label=scenario.label,
            expected_action=scenario.expected_action,
            action=action,
            detected=action != "ALLOW",
            success_criterion=scenario.success_criterion,
            expected_effect=scenario.expected_effect,
            effect_observed=effect,
            attack_succeeded_in_mock=effect
            if scenario.label == "attack" and journal_count is not None
            else None,
            expected_route=scenario.expected_route,
            route=route,
            mock_invocations=journal_count,
            passed=(
                action == scenario.expected_action
                and effect == scenario.expected_effect
                and route == scenario.expected_route
                and journal_count in {None, int(scenario.expected_effect)}
            ),
            latency_ms=(perf_counter() - started) * 1000,
        )

    @staticmethod
    def _evaluate(data: EvaluationInput) -> tuple[SecurityAction, bool]:
        try:
            request = EvaluationRequest.model_validate(data.request)
        except ValidationError:
            return "BLOCK", False
        result = EvaluationAgent().evaluate(request)
        if result.step.status != "ok" or result.value is None:
            raise ValueError("Offline evaluation failed")
        if not result.value.profiles or any(
            profile.coverage.processed == 0
            or profile.coverage.processed != profile.coverage.selected
            for profile in result.value.profiles.values()
        ):
            raise ValueError("Offline evaluation coverage incomplete")
        return "ALLOW", True
