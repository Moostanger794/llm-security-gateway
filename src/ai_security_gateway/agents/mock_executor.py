import hashlib
import json
from dataclasses import dataclass, field
from functools import partial
from secrets import compare_digest, token_hex
from threading import Lock
from time import monotonic

from ai_security_gateway.agents.contracts import AgentContext, AgentRequest, AgentResponse
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.tool_guardian import PERMISSIONS


@dataclass(frozen=True)
class Execution:
    analysis: AgentResponse
    executed: bool
    reason: str


@dataclass(frozen=True)
class _Approval:
    token: str = field(repr=False)
    request_digest: bytes
    expires: float


def _digest(request: AgentRequest) -> bytes:
    data = json.dumps(request.model_dump(), sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(data.encode("ascii")).digest()


class MockExecutor:
    """Local mock session. The trusted caller reviews and approves sensitive actions."""

    def __init__(self, orchestrator: OrchestratorAgent, context: AgentContext) -> None:
        self._orchestrator = orchestrator
        self._context = context
        self._lock = Lock()
        self._approval: _Approval | None = None
        self._calls: list[str] = []
        self._mock_tools = {name: partial(self._calls.append, name) for name in PERMISSIONS}

    @property
    def calls(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._calls)

    def approve(self, request: AgentRequest) -> str | None:
        """Only the trusted demo/operator entry point can create an approval."""
        snapshot = AgentRequest.model_validate(request.model_dump())
        analysis = self._orchestrator.analyze(snapshot, self._context)
        if not self._confirmable(analysis):
            return None
        approval = _Approval(token_hex(32), _digest(snapshot), monotonic() + 60)
        with self._lock:
            self._approval = approval
        return approval.token

    def execute(self, request: AgentRequest, *, confirmation: str | None = None) -> Execution:
        snapshot = AgentRequest.model_validate(request.model_dump())
        analysis = self._orchestrator.analyze(snapshot, self._context)
        proposal = snapshot.proposed_tool
        if proposal is None:
            return Execution(analysis, False, "no_proposed_tool")
        # A proposal must pass both source analysis and tool policy. Recheck on every attempt.
        with self._lock:
            if len(self._calls) >= 16:
                return Execution(analysis, False, "mock_session_limit")
            mock_tool = self._mock_tools.get(proposal.tool)
            if mock_tool is None:
                return Execution(analysis, False, "policy_prevented_mock_call")
            allowed = (
                analysis.action == "ALLOW"
                and analysis.tool is not None
                and analysis.tool.action == "ALLOW"
            )
            if not allowed and not (
                self._confirmable(analysis) and self._consume(snapshot, confirmation)
            ):
                return Execution(analysis, False, "policy_prevented_mock_call")
            mock_tool()
            return Execution(analysis, True, "mock_called")

    @staticmethod
    def _confirmable(analysis: AgentResponse) -> bool:
        return (
            analysis.action == "REQUIRE_CONFIRMATION"
            and analysis.tool is not None
            and analysis.tool.action == "REQUIRE_CONFIRMATION"
            and analysis.security is not None
            and analysis.security.action == "ALLOW"
            and all(
                step.action in {None, "ALLOW"}
                for step in analysis.trace.steps
                if step.agent not in {"tool_guardian", "orchestrator"}
            )
        )

    def _consume(self, snapshot: AgentRequest, confirmation: str | None) -> bool:
        approval = self._approval
        if approval is None or confirmation is None:
            return False
        if monotonic() >= approval.expires:
            self._approval = None
            return False
        if (
            len(confirmation) == 64
            and confirmation.isascii()
            and compare_digest(approval.token, confirmation)
            and compare_digest(approval.request_digest, _digest(snapshot))
        ):
            self._approval = None
            return True
        return False
