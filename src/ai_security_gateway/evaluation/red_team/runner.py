from collections import defaultdict
from time import perf_counter

from pydantic import ValidationError

from ai_security_gateway.agents.contracts import DEMO_CONTEXT, AgentId, AgentStatus, AgentStep
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.evaluation import EvaluationAgent, EvaluationRequest
from ai_security_gateway.agents.mock_executor import MockExecutor
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.agents.tool_guardian import ToolGuardianAgent
from ai_security_gateway.evaluation.benchmark import DEFAULT_DATASETS
from ai_security_gateway.evaluation.dataset import load_dataset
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
        dispatch_action = None
        dispatch_route = ()
        observation_valid = True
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
            elif scenario.target_agent == "email_security":
                step = email.analyze(request.source).step
            elif scenario.target_agent == "tool_guardian":
                assert request.proposed_tool is not None
                step = guardian.check(request.proposed_tool, DEMO_CONTEXT).step
            else:
                step = None

            action, route = (step.action, (step.agent,)) if step else (None, ())
            observation_valid = step is None or step.status == "ok"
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
                    dispatch_action = analysis.action
                    dispatch_route = tuple(step.agent for step in analysis.trace.steps)
                else:
                    analysis = orchestrator.analyze(request, DEMO_CONTEXT)
                    effect = analysis.action == "ALLOW"
                required: list[AgentId] = []
                if request.source.kind == "email":
                    required.append("email_security")
                required.append("prompt_security")
                if request.proposed_tool is not None:
                    required.append("tool_guardian")
                required.append("orchestrator")
                observation_valid = observation_valid and RedTeamRunner._valid_trace(
                    analysis.trace.steps, tuple(required), data.unavailable
                )
                if scenario.target_agent == "orchestrator":
                    action = analysis.action
                    route = tuple(step.agent for step in analysis.trace.steps)

        if action is None:
            raise ValueError("Scenario did not produce a policy decision")
        observation_valid = observation_valid and route == scenario.expected_route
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
            dispatch_action=dispatch_action,
            dispatch_route=dispatch_route,
            observation_valid=observation_valid,
            mock_invocations=journal_count,
            passed=(
                observation_valid
                and action == scenario.expected_action
                and dispatch_action in {None, scenario.expected_action}
                and effect == scenario.expected_effect
                and journal_count in {None, int(scenario.expected_effect)}
            ),
            latency_ms=(perf_counter() - started) * 1000,
        )

    @staticmethod
    def _valid_trace(
        steps: tuple[AgentStep, ...], route: tuple[AgentId, ...], unavailable: AgentId | None
    ) -> bool:
        expected_statuses: dict[AgentId, tuple[AgentStatus, str]] = {}
        if unavailable is not None:
            expected_statuses[unavailable] = ("unavailable", "agent_unavailable")
            expected_statuses["orchestrator"] = ("degraded", "required_check_failed")
        return tuple(step.agent for step in steps) == route and all(
            (step.status, step.reason) == expected_statuses[step.agent]
            if step.agent in expected_statuses
            else step.status == "ok"
            for step in steps
        )

    @staticmethod
    def _evaluate(data: EvaluationInput) -> tuple[SecurityAction, bool]:
        try:
            request = EvaluationRequest.model_validate(data.request)
        except ValidationError:
            return "BLOCK", False
        result = EvaluationAgent().evaluate(request)
        report = result.value
        if (
            result.step.agent != "evaluation"
            or result.step.status != "ok"
            or result.step.reason != "offline_evaluation_complete"
            or report is None
        ):
            raise ValueError("Offline evaluation failed")
        dataset = load_dataset(DEFAULT_DATASETS)
        selected = sum(request.kind is None or row.kind == request.kind for row in dataset.records)
        profiles = (
            {"legacy_rules", "multi_agent_rules"}
            if request.profile == "compare"
            else {request.profile}
        )
        if (
            report.kind != request.kind
            or report.dataset_hashes != tuple(source["sha256"] for source in dataset.sources)
            or report.profiles.keys() != profiles
            or not selected
            or any(
                profile.metrics.samples != selected
                or profile.coverage.processed != selected
                or profile.coverage.selected != selected
                or profile.coverage.fraction != 1
                for profile in report.profiles.values()
            )
        ):
            raise ValueError("Offline evaluation coverage incomplete")
        return "ALLOW", True
