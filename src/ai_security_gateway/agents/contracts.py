from dataclasses import dataclass
from typing import Annotated, Literal, get_args
from uuid import uuid4

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from ai_security_gateway.api.schemas import EmailRequest, PromptRequest
from ai_security_gateway.llm.models import LLMStatus
from ai_security_gateway.models.security import SecurityAction, SecurityResult

AgentId = Literal[
    "orchestrator", "prompt_security", "email_security", "tool_guardian", "evaluation"
]
AgentStatus = Literal["ok", "degraded", "unavailable", "error"]
RunId = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
ToolAction = Literal["ALLOW", "REQUIRE_CONFIRMATION", "BLOCK"]
MAX_TOOL_ARGUMENT_LENGTH = 4000
Argument = Annotated[str, Field(max_length=MAX_TOOL_ARGUMENT_LENGTH)]

DIAGNOSTIC_CODES = frozenset(
    {
        "agent_failed",
        "agent_unavailable",
        "invalid_agent_result",
        "combined_policy",
        "required_check_failed",
        "scoring_failed",
        "optional_classifier_degraded",
        "rules",
        "hybrid",
        "email_signals_checked",
        "email_check_failed",
        "tool_policy_failed",
        "unknown_tool",
        "invalid_arguments",
        "destination_denied",
        "resource_denied",
        "untrusted_tool_instructions",
        "sensitive_mock_action",
        "scoped_read",
        "evaluation_busy",
        "dataset_too_large",
        "no_matching_samples",
        "offline_evaluation_complete",
        "evaluation_failed",
        "red_team_complete",
        "red_team_failed",
        *(f"fallback_{status}" for status in get_args(LLMStatus) if status != "success"),
    }
)


def _diagnostic_code(value: str) -> str:
    if value not in DIAGNOSTIC_CODES:
        raise ValueError("Invalid agent diagnostic code")
    return value


DiagnosticCode = Annotated[str, AfterValidator(_diagnostic_code)]


class Contract(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


class AgentInfo(Contract):
    id: AgentId
    owner: str
    capabilities: tuple[str, ...]


class ToolProposal(Contract):
    tool: str = Field(min_length=1, max_length=64, repr=False)
    arguments: dict[str, Argument] = Field(max_length=8, repr=False)


class TextSource(PromptRequest):
    kind: Literal["prompt", "document"]


class EmailSource(EmailRequest):
    kind: Literal["email"]


Source = Annotated[TextSource | EmailSource, Field(discriminator="kind")]


class AgentRequest(Contract):
    source: Source = Field(repr=False)
    proposed_tool: ToolProposal | None = Field(default=None, repr=False)


@dataclass(frozen=True)
class AgentContext:
    """Trusted application-owned limits. Never deserialize from an API request."""

    documents: frozenset[str] = frozenset()
    emails: frozenset[str] = frozenset()
    editable_documents: frozenset[str] = frozenset()
    deletable_files: frozenset[str] = frozenset()
    recipients: frozenset[str] = frozenset()
    services: frozenset[str] = frozenset()


DEMO_CONTEXT = AgentContext(
    documents=frozenset({"demo-doc"}),
    emails=frozenset({"demo-email"}),
    editable_documents=frozenset({"demo-doc"}),
    deletable_files=frozenset({"demo-file"}),
    recipients=frozenset({"reviewer@example.test"}),
    services=frozenset({"mock-review"}),
)


class AgentStep(Contract):
    model_config = ConfigDict(revalidate_instances="always")

    agent: AgentId
    status: AgentStatus
    action: SecurityAction | None = None
    reason: DiagnosticCode
    elapsed_ms: float = Field(ge=0, allow_inf_nan=False)


@dataclass(frozen=True)
class AgentResult[T]:
    step: AgentStep
    value: T


class AgentTrace(Contract):
    run_id: RunId = Field(default_factory=lambda: uuid4().hex)
    steps: tuple[AgentStep, ...]


class ToolDecision(Contract):
    model_config = ConfigDict(revalidate_instances="always")

    action: ToolAction
    reason: DiagnosticCode


class AgentResponse(Contract):
    action: SecurityAction
    security: SecurityResult | None
    tool: ToolDecision | None
    trace: AgentTrace
