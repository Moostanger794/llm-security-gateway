from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from time import perf_counter
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from ai_security_gateway import __version__
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.evaluation import EvaluationAgent
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.agents.tool_guardian import ToolGuardianAgent
from ai_security_gateway.agents.trace_store import TraceStore
from ai_security_gateway.api.agent_routes import router as agent_router
from ai_security_gateway.api.body_limit import RequestBodyLimit
from ai_security_gateway.api.errors import (
    error_response,
    http_error_handler,
    validation_error_handler,
)
from ai_security_gateway.api.routes import router
from ai_security_gateway.api.schemas import ErrorResponse
from ai_security_gateway.core.config import Settings
from ai_security_gateway.core.logging import configure_logging, logger
from ai_security_gateway.llm import Classifier, build_classifier
from ai_security_gateway.llm.provider import RequestBudget
from ai_security_gateway.orchestration import SecurityOrchestrator


def create_app(
    settings: Settings | None = None, *, classifier: Classifier | None = None
) -> FastAPI:
    """Build an isolated app; no external services or secrets are required."""
    settings = settings if settings is not None else Settings()
    owned_classifier = classifier
    agent_classifier = classifier
    if owned_classifier is None and settings.enable_llm_analysis:
        owned_classifier = build_classifier(settings)
        agent_classifier = build_classifier(
            settings, RequestBudget(settings.phase7_llm_max_requests)
        )
    service = SecurityOrchestrator(
        classifier=owned_classifier,
        mode="hybrid" if settings.enable_llm_analysis else "rules",
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(settings.log_level)
        logger.info("application_started version=%s", __version__)
        try:
            yield
        finally:
            if agent_classifier is not None and agent_classifier is not owned_classifier:
                await run_in_threadpool(agent_classifier.close)
            if owned_classifier is not None:
                await run_in_threadpool(owned_classifier.close)
            logger.info("application_stopped")

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        debug=False,
        lifespan=lifespan,
        responses={
            404: {"model": ErrorResponse},
            405: {"model": ErrorResponse},
            422: {"model": ErrorResponse},
            500: {"model": ErrorResponse},
        },
    )
    app.state.settings = settings
    app.state.orchestrator = service
    email_agent = EmailSecurityAgent()
    tool_agent = ToolGuardianAgent()
    app.state.rules_agent_orchestrator = OrchestratorAgent(
        PromptSecurityAgent(), email_agent, tool_agent
    )
    app.state.agent_orchestrator = app.state.rules_agent_orchestrator
    if settings.enable_llm_analysis:
        app.state.agent_orchestrator = OrchestratorAgent(
            PromptSecurityAgent(agent_classifier, mode="hybrid"), email_agent, tool_agent
        )
    app.state.agent_traces = TraceStore()
    app.state.evaluation_agent = EvaluationAgent()
    app.add_exception_handler(HTTPException, http_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_middleware(RequestBodyLimit)

    @app.middleware("http")
    async def request_logging(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        started = perf_counter()
        request.state.request_id = uuid4().hex
        try:
            response = await call_next(request)
        except Exception as exc:
            # HTTP boundary: redact exception messages/tracebacks that may contain secrets.
            logger.error(
                "request_failed request_id=%s error_type=%s",
                request.state.request_id,
                type(exc).__name__,
            )
            response = error_response(request, 500, "Internal server error")
        elapsed_ms = (perf_counter() - started) * 1000
        response.headers["X-Request-ID"] = request.state.request_id
        if request.url.path == "/agents" or request.url.path.startswith("/agents/"):
            response.headers["Cache-Control"] = "no-store"
        # Do not log raw paths, query strings, bodies, or headers.
        logger.info(
            "request_completed request_id=%s status=%s processing_time_ms=%.3f",
            request.state.request_id,
            response.status_code,
            elapsed_ms,
        )
        return response

    app.include_router(router)
    app.include_router(agent_router)
    return app


app = create_app()
