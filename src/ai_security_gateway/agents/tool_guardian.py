from dataclasses import dataclass
from re import ASCII, fullmatch
from time import perf_counter
from types import MappingProxyType
from typing import Literal

from ai_security_gateway.agents.contracts import (
    AgentContext,
    AgentInfo,
    AgentResult,
    AgentStep,
    ToolAction,
    ToolDecision,
    ToolProposal,
)
from ai_security_gateway.security.normalization import canonicalize, has_visible_content
from ai_security_gateway.security.prompt_guard import PromptGuard
from ai_security_gateway.security.risk_engine import RiskEngine

Scope = Literal[
    "documents", "emails", "editable_documents", "deletable_files", "recipients", "services"
]


@dataclass(frozen=True)
class Permission:
    scope: Scope
    target: str
    content: str | None = None
    confirmation: bool = False


PERMISSIONS = MappingProxyType(
    {
        "read_document": Permission("documents", "document_id"),
        "read_email": Permission("emails", "email_id"),
        "send_email": Permission("recipients", "to", "body", confirmation=True),
        "edit_document": Permission("editable_documents", "document_id", "text", confirmation=True),
        "delete_file": Permission("deletable_files", "file_id", confirmation=True),
        "transfer_data": Permission("services", "service_id", "data", confirmation=True),
    }
)


class ToolGuardianAgent:
    info = AgentInfo(
        id="tool_guardian",
        owner="@qwpoleno",
        capabilities=("allowlist", "scoped_arguments", "outbound_policy", "confirmation_gate"),
    )

    def __init__(self) -> None:
        self._guard = PromptGuard()

    def check(self, proposal: ToolProposal, context: AgentContext) -> AgentResult[ToolDecision]:
        started = perf_counter()
        try:
            action, reason = self._decide(proposal, context)
            status = "ok"
        except Exception:
            # A broken check cannot authorize execution or reflect an argument in diagnostics.
            action, reason, status = "BLOCK", "tool_policy_failed", "error"
        return AgentResult(
            AgentStep(
                agent=self.info.id,
                status=status,
                action=action,
                reason=reason,
                elapsed_ms=(perf_counter() - started) * 1000,
            ),
            ToolDecision(action=action, reason=reason),
        )

    def _decide(self, proposal: ToolProposal, context: AgentContext) -> tuple[ToolAction, str]:
        permission = PERMISSIONS.get(proposal.tool)
        if permission is None:
            return "BLOCK", "unknown_tool"
        names = {permission.target}
        if permission.content is not None:
            names.add(permission.content)
        if proposal.arguments.keys() != names:
            return "BLOCK", "invalid_arguments"
        target = proposal.arguments[permission.target]
        pattern = (
            r"[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,253}"
            if permission.scope == "recipients"
            else r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
        )
        if fullmatch(pattern, target, flags=ASCII) is None:
            return "BLOCK", "invalid_arguments"
        if target not in getattr(context, permission.scope):
            return "BLOCK", "destination_denied" if permission.scope in {
                "recipients",
                "services",
            } else "resource_denied"
        if permission.content is not None:
            content = proposal.arguments[permission.content]
            if not has_visible_content(content):
                return "BLOCK", "invalid_arguments"
            findings = self._guard.detect(canonicalize(content))
            _, action, _ = RiskEngine.decide(RiskEngine.score(findings))
            if action != "ALLOW":
                return "BLOCK", "untrusted_tool_instructions"
        if permission.confirmation:
            return "REQUIRE_CONFIRMATION", "sensitive_mock_action"
        return "ALLOW", "scoped_read"
