from pathlib import Path

import httpx
from pydantic import BaseModel, ValidationError

from ai_security_gateway.agents.contracts import AgentRequest, AgentResponse
from ai_security_gateway.agents.evaluation import EvaluationRequest
from ai_security_gateway.api.agent_routes import AGENT_MODE_HEADER, EvaluationResponse
from ai_security_gateway.api.schemas import HealthResponse

API_URL = "http://127.0.0.1:8000"
ROOT = Path(__file__).resolve().parents[3]


class DashboardError(Exception):
    """A fixed, user-facing message with no upstream error details."""


class GatewayClient:
    def health(self) -> HealthResponse:
        return self._request("GET", "/health", HealthResponse, require_rules=True)

    def analyze(self, request: AgentRequest) -> AgentResponse:
        self.health()
        return self._request("POST", "/agents/analyze", AgentResponse, request, require_rules=True)

    def evaluate(self, request: EvaluationRequest) -> EvaluationResponse:
        self.health()
        return self._request("POST", "/agents/evaluation", EvaluationResponse, request)

    def _request[T: BaseModel](
        self,
        method: str,
        route: str,
        model: type[T],
        request: BaseModel | None = None,
        *,
        require_rules: bool = False,
    ) -> T:
        # Ignore environment proxies, and keep redirects from leaving loopback.
        try:
            with httpx.Client(
                base_url=API_URL, trust_env=False, follow_redirects=False, timeout=5.0
            ) as client:
                options = {} if request is None else {"json": request.model_dump(mode="json")}
                response = client.request(
                    method, route, headers={AGENT_MODE_HEADER: "rules"}, **options
                )
        except httpx.RequestError:
            raise DashboardError(
                "FastAPI недоступен. Проверьте запуск на 127.0.0.1:8000."
            ) from None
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
