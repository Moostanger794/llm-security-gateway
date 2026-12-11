from time import perf_counter

from ai_security_gateway.agents.contracts import AgentInfo, AgentResult, AgentStep, EmailSource
from ai_security_gateway.security.email_guard import EmailGuard
from ai_security_gateway.security.risk_engine import Finding, RiskEngine


class EmailSecurityAgent:
    info = AgentInfo(
        id="email_security",
        owner="@Vladusix",
        capabilities=("sender_and_url_signals", "phishing", "social_engineering", "prompt_handoff"),
    )

    def __init__(self) -> None:
        self._guard = EmailGuard()

    def analyze(self, source: EmailSource) -> AgentResult[tuple[Finding, ...]]:
        started = perf_counter()
        try:
            findings = self._guard.detect_signals(source.sender, source.subject, source.body)
            _, action, _ = RiskEngine.decide(RiskEngine.score(findings))
            status, reason = "ok", "email_signals_checked"
        except Exception:
            findings = []
            action, status, reason = "BLOCK", "error", "email_check_failed"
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
