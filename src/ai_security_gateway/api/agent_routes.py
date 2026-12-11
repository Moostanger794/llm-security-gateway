from fastapi import APIRouter, HTTPException, Request, Response

from ai_security_gateway.agents.contracts import (
    DEMO_CONTEXT,
    AgentInfo,
    AgentRequest,
    AgentResponse,
    AgentTrace,
    Contract,
    RunId,
    ToolDecision,
    ToolProposal,
)
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.evaluation import (
    EvaluationAgent,
    EvaluationReport,
    EvaluationRequest,
)
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.agents.tool_guardian import ToolGuardianAgent

router = APIRouter(prefix="/agents", tags=["agents"])
AGENT_MODE_HEADER = "X-Agent-Analysis-Mode"


class ToolCheckResponse(Contract):
    decision: ToolDecision
    trace: AgentTrace


class EvaluationResponse(Contract):
    report: EvaluationReport | None
    trace: AgentTrace


@router.get("")
def list_agents() -> tuple[AgentInfo, ...]:
    return (
        OrchestratorAgent.info,
        PromptSecurityAgent.info,
        EmailSecurityAgent.info,
        ToolGuardianAgent.info,
        EvaluationAgent.info,
    )


@router.post("/analyze")
def analyze(payload: AgentRequest, request: Request, response: Response) -> AgentResponse:
    service: OrchestratorAgent = request.app.state.agent_orchestrator
    if request.headers.get(AGENT_MODE_HEADER) == "rules":
        service = request.app.state.rules_agent_orchestrator
        response.headers[AGENT_MODE_HEADER] = "rules"
    result = service.analyze(payload, DEMO_CONTEXT)
    request.app.state.agent_traces.put(result.trace)
    return result


@router.post("/tools/check")
def check_tool(payload: ToolProposal, request: Request) -> ToolCheckResponse:
    service: OrchestratorAgent = request.app.state.agent_orchestrator
    result = service.check_tool(payload, DEMO_CONTEXT)
    trace = AgentTrace(steps=(result.step,))
    request.app.state.agent_traces.put(trace)
    return ToolCheckResponse(decision=result.value, trace=trace)


@router.get("/traces/{run_id}")
def get_trace(run_id: RunId, request: Request) -> AgentTrace:
    trace = request.app.state.agent_traces.get(run_id)
    if trace is None:
        raise HTTPException(404, "Trace not found")
    return trace


@router.post(
    "/evaluation",
    responses={
        409: {"model": EvaluationResponse},
        503: {"model": EvaluationResponse},
    },
)
def evaluate(
    payload: EvaluationRequest, request: Request, response: Response
) -> EvaluationResponse:
    service: EvaluationAgent = request.app.state.evaluation_agent
    result = service.evaluate(payload)
    trace = AgentTrace(steps=(result.step,))
    request.app.state.agent_traces.put(trace)
    if result.step.status == "unavailable":
        response.status_code = 409
    elif result.step.status == "error":
        response.status_code = 503
    return EvaluationResponse(report=result.value, trace=trace)
