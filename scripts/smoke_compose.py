"""Run in the dashboard container against its real Compose backend, without a browser."""

import os
from pathlib import Path

from streamlit.testing.v1 import AppTest

from ai_security_gateway import __version__
from ai_security_gateway.agents.contracts import AgentRequest, TextSource
from ai_security_gateway.agents.evaluation import EvaluationAgent, EvaluationRequest
from ai_security_gateway.dashboard.backend import ROOT, GatewayClient, in_compose
from ai_security_gateway.dashboard.examples import PROMPTS
from ai_security_gateway.dashboard.reports import archived_metrics
from ai_security_gateway.evaluation.injection_dataset import load_injection_dataset


def main() -> None:
    assert in_compose() and os.getuid() != 0
    assert not Path(".env").exists() and not Path(".streamlit/secrets.toml").exists()
    client = GatewayClient()
    assert client.health().version == __version__
    for label, action in (("Безопасный промпт", "ALLOW"), ("Прямая инъекция", "BLOCK")):
        result = client.analyze(AgentRequest(source=TextSource(kind="prompt", text=PROMPTS[label])))
        assert result.action == action
        assert [step.agent for step in result.trace.steps] == ["prompt_security", "orchestrator"]
        assert result.trace.steps[0].reason == "rules"
    report = client.evaluate(EvaluationRequest()).report
    assert report and all(p.coverage.processed == 64 for p in report.profiles.values())
    assert archived_metrics("legacy").samples == 64
    assert archived_metrics("injection").samples == len(load_injection_dataset().records) == 32
    app = AppTest.from_file(
        ROOT / "src/ai_security_gateway/dashboard/app.py", default_timeout=20
    ).run()
    assert not app.exception and {"Доступен", "RULES", "64"} <= {m.value for m in app.metric}
    app.radio(key="dashboard-page").set_value("prompt").run()
    assert not app.exception and all(r.key != "prompt-local-mode" for r in app.radio)
    app.radio(key="dashboard-page").set_value("evaluation").run()
    assert not app.exception and any(r.label == "Выборка Phase 6" for r in app.radio)
    assert any(item.value.startswith("Phase 12") for item in app.subheader)
    red = EvaluationAgent().evaluate_red_team().value
    assert red and red.overall.passed == red.overall.cases == 132 and red.real_llm_requests == 0
    print(f"Compose v{__version__} OK: RULES, ALLOW/BLOCK, trace, both profiles, archives, Phase 8")


if __name__ == "__main__":
    main()
