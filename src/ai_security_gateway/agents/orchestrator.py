from collections.abc import Callable
from time import perf_counter

from ai_security_gateway.agents.contracts import (
    AgentContext,
    AgentId,
    AgentInfo,
    AgentRequest,
    AgentResponse,
    AgentResult,
    AgentStep,
    AgentTrace,
    EmailSource,
    ToolDecision,
    ToolProposal,
)
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.agents.tool_guardian import PERMISSIONS, ToolGuardianAgent
from ai_security_gateway.models.security import SecurityAction, SecurityResult
from ai_security_gateway.orchestration import SecurityOrchestrator
from ai_security_gateway.security.risk_engine import Finding, RiskEngine

ACTION_PRIORITY: tuple[SecurityAction, ...] = ("ALLOW", "SANITIZE", "REQUIRE_CONFIRMATION", "BLOCK")


class OrchestratorAgent:
    info = AgentInfo(
        id="orchestrator",
        owner="@lostin0cean",
        capabilities=("source_routing", "evidence_aggregation", "fail_closed", "redacted_trace"),
    )

    def __init__(
        self,
        prompt: PromptSecurityAgent | None,
        email: EmailSecurityAgent | None,
        tools: ToolGuardianAgent | None,
    ) -> None:
        self._prompt = prompt
        self._email = email
        self._tools = tools
        self._scoring = SecurityOrchestrator()

    def analyze(self, request: AgentRequest, context: AgentContext) -> AgentResponse:
        started = perf_counter()
        steps: list[AgentStep] = []
        findings: list[Finding] = []
        source = request.source
        if isinstance(source, EmailSource):
            self._dispatch(
                steps,
                findings,
                EmailSecurityAgent.info.id,
                None if self._email is None else lambda: self._email.analyze(source),
            )
        self._dispatch(
            steps,
            findings,
            PromptSecurityAgent.info.id,
            None if self._prompt is None else lambda: self._prompt.analyze(source),
        )
        tool = None
        if request.proposed_tool is not None:
            tool = self.check_tool(request.proposed_tool, context)
            steps.append(tool.step)

        security: SecurityResult | None = None
        actions: list[SecurityAction] = [step.action for step in steps if step.action is not None]
        status = "ok"
        reason = "combined_policy"
        if any(step.status in {"error", "unavailable"} for step in steps):
            status, reason = "degraded", "required_check_failed"
            actions.append("BLOCK")
        else:
            try:
                security = self._scoring.result_from_findings(findings, started)
                actions.append(security.action)
            except Exception:
                status, reason = "error", "scoring_failed"
                actions.append("BLOCK")
        if status == "ok" and any(step.status == "degraded" for step in steps):
            status, reason = "degraded", "optional_classifier_degraded"
        final = max(actions, key=ACTION_PRIORITY.index)
        steps.append(
            AgentStep(
                agent=self.info.id,
                status=status,
                action=final,
                reason=reason,
                elapsed_ms=(perf_counter() - started) * 1000,
            )
        )
        return AgentResponse(
            action=final,
            security=security,
            tool=tool.value if tool else None,
            trace=AgentTrace(steps=tuple(steps)),
        )

    def check_tool(
        self, proposal: ToolProposal, context: AgentContext
    ) -> AgentResult[ToolDecision]:
        permission = PERMISSIONS.get(proposal.tool)

        def valid(result: AgentResult[ToolDecision]) -> bool:
            step = result.step
            if not isinstance(result.value, ToolDecision):
                return False
            decision = ToolDecision.model_validate(result.value)
            if decision.action != step.action or decision.reason != step.reason:
                return False
            if decision.action == "BLOCK":
                return True
            if permission is None or step.status != "ok":
                return False
            if permission.confirmation:
                return (
                    decision.action == "REQUIRE_CONFIRMATION"
                    and step.reason == "sensitive_mock_action"
                )
            return decision.action == "ALLOW" and step.reason == "scoped_read"

        outcome = self._call(
            ToolGuardianAgent.info.id,
            None if self._tools is None else lambda: self._tools.check(proposal, context),
            valid,
        )
        return (
            outcome
            if isinstance(outcome, AgentResult)
            else AgentResult(outcome, ToolDecision(action="BLOCK", reason=outcome.reason))
        )

    @classmethod
    def _dispatch(
        cls,
        steps: list[AgentStep],
        findings: list[Finding],
        agent: AgentId,
        check: Callable[[], AgentResult[tuple[Finding, ...]]] | None,
    ) -> None:
        def valid(outcome: AgentResult[tuple[Finding, ...]]) -> bool:
            step, evidence = outcome.step, outcome.value
            if not isinstance(evidence, tuple) or not all(isinstance(f, Finding) for f in evidence):
                return False
            if step.status in {"error", "unavailable"}:
                return step.action == "BLOCK"
            # Only an optional classifier can degrade while preserving a rules decision.
            if agent == "prompt_security":
                if step.status == "degraded":
                    if not step.reason.startswith("fallback_"):
                        return False
                elif step.reason not in {"rules", "hybrid"}:
                    return False
            elif step.status != "ok" or step.reason != "email_signals_checked":
                return False
            return step.action == RiskEngine.decide(RiskEngine.score(evidence))[1]

        result = cls._call(agent, check, valid)
        if isinstance(result, AgentResult):
            steps.append(result.step)
            findings.extend(result.value)
        else:
            steps.append(result)

    @staticmethod
    def _call[T](
        agent: AgentId,
        check: Callable[[], AgentResult[T]] | None,
        valid: Callable[[AgentResult[T]], bool],
    ) -> AgentResult[T] | AgentStep:
        started = perf_counter()
        if check is not None:
            try:
                result = check()
                if isinstance(result, AgentResult) and isinstance(result.step, AgentStep):
                    step = AgentStep.model_validate(result.step)
                    if (
                        step.agent == agent
                        and step.action is not None
                        and (
                            step.status == "ok"
                            or step.action == "BLOCK"
                            or (step.status == "degraded" and agent == "prompt_security")
                        )
                        and valid(result)
                    ):
                        return result
            except Exception:
                # Agent boundaries can receive exceptions with untrusted messages.
                status, reason = "error", "agent_failed"
            else:
                status, reason = "error", "invalid_agent_result"
        else:
            status, reason = "unavailable", "agent_unavailable"
        return AgentStep(
            agent=agent,
            status=status,
            action="BLOCK",
            reason=reason,
            elapsed_ms=(perf_counter() - started) * 1000,
        )
