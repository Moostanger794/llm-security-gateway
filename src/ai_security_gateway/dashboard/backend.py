import os
from pathlib import Path

import httpx
from pydantic import BaseModel, ValidationError

from ai_security_gateway.agents.contracts import AgentRequest, AgentResponse
from ai_security_gateway.agents.evaluation import EvaluationRequest
from ai_security_gateway.agents.orchestrator import ACTION_PRIORITY
from ai_security_gateway.api.agent_routes import AGENT_MODE_HEADER, EvaluationResponse
from ai_security_gateway.api.schemas import HealthResponse

ROOT = Path(__file__).resolve().parents[3]


def in_compose() -> bool:
    """Only the deployment selects a fixed service. Never accept a URL from a widget."""
    return os.environ.get("GATEWAY_COMPOSE") == "1"


class DashboardError(Exception):
    """A fixed, user-facing message with no upstream error details."""


class GatewayClient:
    def health(self) -> HealthResponse:
        health = self._request("GET", "/health", HealthResponse, require_rules=True)
        # A server-side default must not turn a partial reply into permission to send input.
        if "status" not in health.model_fields_set:
            raise DashboardError("FastAPI не подтвердил готовность.")
        return health

    def analyze(self, request: AgentRequest) -> AgentResponse:
        self.health()
        result = self._request(
            "POST", "/agents/analyze", AgentResponse, request, require_rules=True
        )
        steps = result.trace.steps
        route = ["email_security"] if request.source.kind == "email" else []
        route.append("prompt_security")
        if request.proposed_tool is not None:
            route.append("tool_guardian")
        route.append("orchestrator")
        if (
            [step.agent for step in steps] != route
            or steps[-1].action != result.action
            or any(
                step.action is None
                or ACTION_PRIORITY.index(step.action) > ACTION_PRIORITY.index(result.action)
                for step in steps
            )
            or (
                result.action != "BLOCK"
                and (
                    result.security is None
                    or ACTION_PRIORITY.index(result.security.action)
                    > ACTION_PRIORITY.index(result.action)
                    or any(step.status != "ok" for step in steps)
                )
            )
        ):
            raise DashboardError("Решение FastAPI не согласуется с trace.")
        return result

    def evaluate(self, request: EvaluationRequest) -> EvaluationResponse:
        self.health()
        response = self._request("POST", "/agents/evaluation", EvaluationResponse, request)
        report = response.report
        expected_reason = "no_matching_samples" if report is None else "offline_evaluation_complete"
        steps = response.trace.steps
        if (
            len(steps) != 1
            or steps[0].agent != "evaluation"
            or steps[0].status != "ok"
            or steps[0].reason != expected_reason
        ):
            raise DashboardError("Отчёт benchmark не согласуется с trace.")
        if report is None:
            return response
        expected = (
            {"legacy_rules", "multi_agent_rules"}
            if request.profile == "compare"
            else {request.profile}
        )
        if report.kind != request.kind or report.profiles.keys() != expected:
            raise DashboardError("Отчёт benchmark не соответствует выбранному типу или профилю.")
        selection = None
        for profile in report.profiles.values():
            coverage = profile.coverage
            counts = {kind: (m.safe, m.attacks) for kind, m in profile.by_kind.items()}
            if (
                not 0 < coverage.processed == coverage.selected == profile.metrics.samples
                or coverage.fraction != 1
                or sum(metrics.samples for metrics in profile.by_kind.values()) != coverage.selected
                or (request.kind is not None and profile.by_kind.keys() != {request.kind})
                or any(
                    m.safe < 0 or m.attacks < 0 or m.safe + m.attacks != m.samples
                    for m in profile.by_kind.values()
                )
                or sum(m.safe for m in profile.by_kind.values()) != profile.metrics.safe
                or sum(m.attacks for m in profile.by_kind.values()) != profile.metrics.attacks
            ):
                raise DashboardError("Отчёт benchmark содержит неполное покрытие.")
            if selection is not None and counts != selection:
                raise DashboardError("Отчёт benchmark сравнивает разные выборки.")
            selection = counts
        return response

    def _request[T: BaseModel](
        self,
        method: str,
        route: str,
        model: type[T],
        request: BaseModel | None = None,
        *,
        require_rules: bool = False,
    ) -> T:
        # Both routes ignore proxy settings and refuse redirects to other destinations.
        origin = "http://backend:8000" if in_compose() else "http://127.0.0.1:8000"
        try:
            with httpx.Client(
                base_url=origin, trust_env=False, follow_redirects=False, timeout=5.0
            ) as client:
                options = {} if request is None else {"json": request.model_dump(mode="json")}
                response = client.request(
                    method, route, headers={AGENT_MODE_HEADER: "rules"}, **options
                )
        except httpx.RequestError:
            raise DashboardError("FastAPI недоступен. Проверьте запуск backend.") from None
        match response.status_code:
            case 422 | 413:
                raise DashboardError("FastAPI отклонил формат или размер входных данных.")
            case 409:
                raise DashboardError("Benchmark уже выполняется. Повторите запуск позже.")
            case 503:
                raise DashboardError("Benchmark завершился ошибкой. Проверьте файлы корпуса.")
            case 200:
                pass
            case _:
                raise DashboardError("FastAPI вернул неожиданный статус.")
        if require_rules and response.headers.get(AGENT_MODE_HEADER) != "rules":
            raise DashboardError("FastAPI не подтвердил поддержку режима RULES.")
        try:
            return model.model_validate_json(response.content)
        except ValidationError:
            raise DashboardError("Ответ FastAPI не соответствует контракту.") from None
