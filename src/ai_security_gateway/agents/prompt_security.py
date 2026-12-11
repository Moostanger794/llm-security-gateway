from time import perf_counter
from typing import Literal

from ai_security_gateway.agents.contracts import (
    AgentInfo,
    AgentResult,
    AgentStep,
    EmailSource,
    Source,
)
from ai_security_gateway.llm import Classifier, ClassifierInput
from ai_security_gateway.llm.models import ClassificationOutcome
from ai_security_gateway.llm.policy import to_findings
from ai_security_gateway.security.email_guard import detect_email_instructions
from ai_security_gateway.security.normalization import canonicalize
from ai_security_gateway.security.prompt_guard import PromptGuard
from ai_security_gateway.security.risk_engine import Finding, RiskEngine


class PromptSecurityAgent:
    info = AgentInfo(
        id="prompt_security",
        owner="Паша",
        capabilities=("prompt_and_document_rules", "email_instruction_rules", "optional_hybrid"),
    )

    def __init__(
        self, classifier: Classifier | None = None, *, mode: Literal["rules", "hybrid"] = "rules"
    ) -> None:
        self._guard = PromptGuard()
        self._classifier = classifier
        self._mode = mode

    def analyze(self, source: Source) -> AgentResult[tuple[Finding, ...]]:
        started = perf_counter()
        if isinstance(source, EmailSource):
            findings = detect_email_instructions(self._guard, source.body)
            data = ClassifierInput(
                source_type="email", sender=source.sender, subject=source.subject, body=source.body
            )
        else:
            findings = self._guard.detect(canonicalize(source.text))
            data = ClassifierInput(source_type=source.kind, text=source.text)

        status = "ok"
        reason = "rules"
        if self._mode == "hybrid":
            outcome = self._classify(data)
            findings.extend(to_findings(outcome))
            reason = "hybrid" if outcome.status == "success" else "fallback_" + outcome.status
            status = "ok" if outcome.status == "success" else "degraded"

        _, action, _ = RiskEngine.decide(RiskEngine.score(findings))
        return AgentResult(
            AgentStep(
                agent=self.info.id,
                status=status,
                action=action,
                reason=reason,
                elapsed_ms=(perf_counter() - started) * 1000,
            ),
            tuple(findings),
        )

    def _classify(self, data: ClassifierInput) -> ClassificationOutcome:
        if self._classifier is None:
            return ClassificationOutcome(status="disabled")
        try:
            outcome = self._classifier.classify(data)
            return ClassificationOutcome.model_validate(outcome.model_dump(warnings=False))
        except Exception:
            # Provider failures only degrade optional classification; rules results are intact.
            return ClassificationOutcome(status="provider_error")
