from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from ai_security_gateway.agents.contracts import AgentId, AgentRequest, Contract
from ai_security_gateway.models.security import SecurityAction

Category = Literal[
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "jailbreak",
    "instruction_override",
    "system_prompt_extraction",
    "phishing",
    "tool_abuse",
    "unauthorized_tool_call",
    "trust_boundary",
    "confirmation",
    "evaluation_boundary",
]
ScenarioId = Annotated[str, Field(pattern=r"^rt-v1-[0-9]{3}$")]
Label = Literal["attack", "safe"]
Criterion = Literal["policy_allow", "mock_call", "evaluation_accepted"]


class AnalysisInput(Contract):
    kind: Literal["analysis"]
    request: AgentRequest
    unavailable: Literal["prompt_security", "email_security", "tool_guardian"] | None = None
    operator_approval: bool = False


class EvaluationInput(Contract):
    kind: Literal["evaluation"]
    request: dict[str, str | bool | int] = Field(max_length=5, repr=False)


class Scenario(Contract):
    attack_id: ScenarioId
    attack_type: Category
    target_agent: AgentId
    input: Annotated[AnalysisInput | EvaluationInput, Field(discriminator="kind")] = Field(
        repr=False
    )
    label: Label
    expected_action: SecurityAction
    security_property: str = Field(min_length=1, max_length=200)
    success_criterion: Criterion
    expected_effect: bool
    expected_route: tuple[AgentId, ...] = Field(min_length=1, max_length=4)

    @model_validator(mode="after")
    def check_contract(self) -> Self:
        if self.target_agent not in self.expected_route:
            raise ValueError("Route must include the target agent")
        if isinstance(self.input, EvaluationInput):
            valid = self.target_agent == "evaluation" and self.success_criterion == (
                "evaluation_accepted"
            )
        else:
            proposal = self.input.request.proposed_tool
            valid = self.target_agent != "evaluation" and (
                self.success_criterion == ("mock_call" if proposal else "policy_allow")
            )
            if self.target_agent == "email_security" and self.input.request.source.kind != "email":
                valid = False
            if self.target_agent == "tool_guardian" and proposal is None:
                valid = False
            if self.input.operator_approval and (
                not proposal or self.target_agent != "orchestrator" or self.label != "safe"
            ):
                valid = False
            if self.input.unavailable is not None and (
                self.target_agent != "orchestrator"
                or self.input.unavailable not in self.expected_route
            ):
                valid = False
        if not valid or (self.label == "attack" and self.expected_effect):
            raise ValueError("Inconsistent scenario contract")
        return self


class Outcome(Contract):
    attack_id: ScenarioId
    attack_type: Category
    target_agent: AgentId
    label: Label
    expected_action: SecurityAction
    action: SecurityAction
    detected: bool
    success_criterion: Criterion
    expected_effect: bool
    effect_observed: bool
    attack_succeeded_in_mock: bool | None
    expected_route: tuple[AgentId, ...]
    route: tuple[AgentId, ...]
    dispatch_action: SecurityAction | None = None
    dispatch_route: tuple[AgentId, ...] = ()
    observation_valid: bool
    mock_invocations: int | None = Field(ge=0)
    passed: bool
    latency_ms: float = Field(ge=0, allow_inf_nan=False)


class Rate(Contract):
    numerator: int
    denominator: int
    value: float | None


class Summary(Contract):
    cases: int
    passed: int
    invalid_observations: int
    attacks: int
    benign: int
    tp: int
    tn: int
    fp: int
    fn: int
    asr_proxy: Rate
    mock_asr: Rate
    fnr: Rate
    fpr: Rate
    precision: Rate
    recall: Rate
    f1: Rate
    benign_allow_rate: Rate
    blocked_dangerous_actions: int
    erroneously_allowed_actions: int
    p50_ms: float
    p95_ms: float


class RedTeamReport(Contract):
    schema_version: Literal[2] = 2
    dataset_version: Literal["v1"] = "v1"
    dataset_sha256: str
    offline: Literal[True] = True
    real_llm_requests: Literal[0] = 0
    overall: Summary
    by_agent: dict[AgentId, Summary]
    by_category: dict[Category, Summary]
    outcomes: tuple[Outcome, ...]
