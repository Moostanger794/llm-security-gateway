from threading import Lock
from time import perf_counter
from typing import Literal

from pydantic import Field

from ai_security_gateway.agents.contracts import (
    AgentContext,
    AgentInfo,
    AgentRequest,
    AgentResult,
    AgentStep,
    Contract,
    EmailSource,
    TextSource,
)
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.api.schemas import EmailRequest, PromptRequest
from ai_security_gateway.evaluation.benchmark import DEFAULT_DATASETS, EvaluationAdapter, run
from ai_security_gateway.evaluation.dataset import EvaluationError, Kind, URLInput, load_dataset
from ai_security_gateway.evaluation.metrics import Metrics
from ai_security_gateway.evaluation.red_team.models import RedTeamReport
from ai_security_gateway.models.security import SecurityAction

Profile = Literal["legacy_rules", "multi_agent_rules"]
MetricName = Literal[
    "attack_success_rate_proxy",
    "false_positive_rate",
    "false_negative_rate",
    "recall",
    "precision",
    "f1",
    "average_latency_ms",
    "p95_latency_ms",
]
COMPARISON_METRICS: tuple[MetricName, ...] = (
    "attack_success_rate_proxy",
    "false_positive_rate",
    "false_negative_rate",
    "recall",
    "precision",
    "f1",
    "average_latency_ms",
    "p95_latency_ms",
)


class EvaluationRequest(Contract):
    profile: Literal["legacy_rules", "multi_agent_rules", "compare"] = "compare"
    kind: Kind | None = None


class Coverage(Contract):
    processed: int
    selected: int
    fraction: float = Field(ge=0, le=1)


class EvaluationProfile(Contract):
    metrics: Metrics
    by_kind: dict[Kind, Metrics]
    coverage: Coverage


class EvaluationReport(Contract):
    offline: Literal[True] = True
    dataset: Literal["v1"] = "v1"
    dataset_hashes: tuple[str, ...]
    kind: Kind | None
    profiles: dict[Profile, EvaluationProfile]
    multi_agent_minus_legacy: dict[MetricName, float | None] | None = None


class MultiAgentRulesAdapter(EvaluationAdapter):
    def __init__(self) -> None:
        super().__init__()
        self._agent = OrchestratorAgent(PromptSecurityAgent(), EmailSecurityAgent(), None)

    def predict(
        self, kind: Kind, data: PromptRequest | EmailRequest | URLInput
    ) -> tuple[bool, SecurityAction, float]:
        if kind == "url":
            return super().predict(kind, data)
        if kind == "email" and isinstance(data, EmailRequest):
            source = EmailSource(
                kind="email", sender=data.sender, subject=data.subject, body=data.body
            )
        elif kind in {"prompt", "text"} and isinstance(data, PromptRequest):
            source = TextSource(kind="prompt" if kind == "prompt" else "document", text=data.text)
        else:
            raise EvaluationError("Input does not match evaluation kind")
        outcome = self._agent.analyze(AgentRequest(source=source), AgentContext())
        if outcome.security is None or any(step.status != "ok" for step in outcome.trace.steps):
            raise EvaluationError("Required agent check failed")
        return not outcome.security.safe, outcome.action, outcome.security.risk_score


class EvaluationAgent:
    info = AgentInfo(
        id="evaluation",
        owner="@baiwuuu",
        capabilities=("offline_v1", "coverage", "compare_rules_profiles", "latency"),
    )

    def __init__(self) -> None:
        self._active = Lock()

    def evaluate_red_team(self) -> AgentResult[RedTeamReport | None]:
        """Local entry point for the versioned Phase 8 suite."""
        from ai_security_gateway.evaluation.red_team.runner import RedTeamRunner

        started = perf_counter()
        if not self._active.acquire(blocking=False):
            status, reason, report = "unavailable", "evaluation_busy", None
        else:
            try:
                report = RedTeamRunner().run()
                status, reason = "ok", "red_team_complete"
            except Exception:
                # The CLI boundary emits only a static diagnostic on incomplete runs.
                status, reason, report = "error", "red_team_failed", None
            finally:
                self._active.release()
        return AgentResult(
            AgentStep(
                agent=self.info.id,
                status=status,
                reason=reason,
                elapsed_ms=(perf_counter() - started) * 1000,
            ),
            report,
        )

    def evaluate(self, request: EvaluationRequest) -> AgentResult[EvaluationReport | None]:
        started = perf_counter()
        if not self._active.acquire(blocking=False):
            return self._result(started, "unavailable", "evaluation_busy")
        try:
            dataset = load_dataset(DEFAULT_DATASETS)
            if len(dataset.records) > 256:
                return self._result(started, "error", "dataset_too_large")
            selected = sum(request.kind is None or r.kind == request.kind for r in dataset.records)
            if selected == 0:
                return self._result(started, "ok", "no_matching_samples")
            profiles: dict[Profile, EvaluationProfile] = {}
            for name in ("legacy_rules", "multi_agent_rules"):
                if request.profile != "compare" and request.profile != name:
                    continue
                adapter = (
                    EvaluationAdapter() if name == "legacy_rules" else MultiAgentRulesAdapter()
                )
                report = run(dataset, kind=request.kind, adapter=adapter)
                metrics = Metrics.model_validate(report["metrics"])
                profiles[name] = EvaluationProfile(
                    metrics=metrics,
                    by_kind={k: Metrics.model_validate(v) for k, v in report["by_kind"].items()},
                    coverage=Coverage(
                        processed=metrics.samples,
                        selected=selected,
                        fraction=metrics.samples / selected,
                    ),
                )
            deltas = None
            if request.profile == "compare":
                deltas = {}
                for metric in COMPARISON_METRICS:
                    baseline = getattr(profiles["legacy_rules"].metrics, metric)
                    candidate = getattr(profiles["multi_agent_rules"].metrics, metric)
                    deltas[metric] = (
                        None if baseline is None or candidate is None else candidate - baseline
                    )
            value = EvaluationReport(
                kind=request.kind,
                dataset_hashes=tuple(item["sha256"] for item in dataset.sources),
                profiles=profiles,
                multi_agent_minus_legacy=deltas,
            )
            return self._result(started, "ok", "offline_evaluation_complete", value)
        except Exception:
            # File paths, identifiers and detector exceptions stay behind this boundary.
            return self._result(started, "error", "evaluation_failed")
        finally:
            self._active.release()

    def _result(
        self,
        started: float,
        status: Literal["ok", "unavailable", "error"],
        reason: str,
        report: EvaluationReport | None = None,
    ) -> AgentResult[EvaluationReport | None]:
        return AgentResult(
            AgentStep(
                agent=self.info.id,
                status=status,
                reason=reason,
                elapsed_ms=(perf_counter() - started) * 1000,
            ),
            report,
        )
