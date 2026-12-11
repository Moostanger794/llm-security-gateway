import socket
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from ai_security_gateway.api.agent_routes import AGENT_MODE_HEADER
from ai_security_gateway.core.config import Settings
from ai_security_gateway.main import create_app

streamlit = pytest.importorskip("streamlit")
pytest.importorskip("plotly")

from streamlit.testing.v1 import AppTest  # noqa: E402

from ai_security_gateway.dashboard import backend, operations  # noqa: E402


@pytest.fixture
def dashboard(monkeypatch):
    observed = []
    addresses = []
    original_lookup = socket.getaddrinfo

    def local_lookup(host, *args, **kwargs):
        addresses.append(host)
        assert host in {"127.0.0.1", "::1", None}
        return original_lookup(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local_lookup)

    class NoCallsClassifier:
        def classify(self, request):
            pytest.fail("The dashboard must never use the external classifier")

        def close(self):
            pass

    app = create_app(
        Settings(_env_file=None, enable_llm_analysis=True, allow_external_llm=True),
        classifier=NoCallsClassifier(),
    )
    with TestClient(app) as api:

        def handle(request):
            observed.append((request.method, str(request.url), request.headers[AGENT_MODE_HEADER]))
            assert request.url.host == "127.0.0.1" and request.url.port == 8000
            return api.send(request)

        def client(**kwargs):
            return httpx.Client(transport=httpx.MockTransport(handle), **kwargs)

        monkeypatch.setattr(
            backend, "httpx", SimpleNamespace(Client=client, RequestError=httpx.RequestError)
        )
        test_app = AppTest.from_file(
            backend.ROOT / "src/ai_security_gateway/dashboard/app.py", default_timeout=20
        ).run()
        yield test_app, observed


def navigate(app, key):
    app.radio(key="dashboard-page").set_value(key).run()
    assert not app.exception


def clicked(app, label):
    return next(button for button in app.button if button.label == label).click().run()


def test_overview_team_and_orchestrator_routes(dashboard):
    app, observed = dashboard
    assert {metric.value for metric in app.metric} >= {"Доступен", "RULES", "64"}
    navigate(app, "team")
    assert "@lostin0cean" in app.dataframe[0].value["Участник"].tolist()
    navigate(app, "orchestrator")
    app.radio(key="orchestrator-kind").set_value("document").run()
    app.text_area(key="orchestrator-text").set_value("Review the meeting note.")
    clicked(app, "Анализировать")
    analysis = app.session_state["orchestrator-result"][1]
    assert analysis.action == "ALLOW"
    assert tuple(s.agent for s in analysis.trace.steps) == ("prompt_security", "orchestrator")
    assert observed[-1] == ("POST", "http://127.0.0.1:8000/agents/analyze", "rules")
    app.radio(key="orchestrator-kind").set_value("email").run()
    assert not app.success
    app.selectbox(key="orchestrator-example-email").set_value("Обычное письмо").run()
    clicked(app, "Анализировать")
    assert tuple(s.agent for s in app.session_state["orchestrator-result"][1].trace.steps) == (
        "email_security",
        "prompt_security",
        "orchestrator",
    )


@pytest.mark.parametrize(
    ("step", "page", "expected", "threat"),
    [
        (0, "prompt", "ALLOW", None),
        (1, "prompt", "BLOCK", "instruction_override"),
        (2, "email", "BLOCK", "instruction_override"),
        (3, "email", "BLOCK", "phishing"),
    ],
)
def test_analysis_demo_scenarios(dashboard, step, page, expected, threat):
    app, _ = dashboard
    app.selectbox(key="demo-step").set_value(step).run()
    clicked(app, "Подготовить сценарий")
    assert app.radio(key="dashboard-page").value == page
    clicked(app, "Анализировать")
    assert not app.exception
    result = app.session_state[f"{page}-result"][1]
    assert result.action == expected
    if threat:
        assert threat in result.security.threats
    if step == 3:
        assert "suspicious_url" in result.security.threats


def test_empty_oversize_and_missing_backend(dashboard, monkeypatch):
    app, observed = dashboard
    # Relax the widget limit so AppTest can emulate an oversized client request.
    monkeypatch.setattr(operations, "MAX_PROMPT_LENGTH", 20001)
    navigate(app, "prompt")
    count = len(observed)
    for bad_text in ("\u200b ", "x" * 20001):
        app.text_area(key="prompt-text").set_value(bad_text)
        clicked(app, "Анализировать")
        assert app.error
    assert len(observed) == count

    def unavailable(**kwargs):
        def handle(request):
            raise httpx.ConnectError("private diagnostic", request=request)

        return httpx.Client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(
        backend, "httpx", SimpleNamespace(Client=unavailable, RequestError=httpx.RequestError)
    )
    app.text_area(key="prompt-text").set_value("Test safe input.")
    clicked(app, "Анализировать")
    assert "недоступен" in app.error[0].value
    assert "private diagnostic" not in app.error[0].value


def test_guarded_tool_execution_and_session_isolation(dashboard):
    app, _ = dashboard
    navigate(app, "tool")
    for example, expected_effect in (
        ("Запрещённый ресурс", False),
        ("Безопасное чтение", True),
        ("Подтверждение отправки", False),
    ):
        app.selectbox(key="tool-example-tool").set_value(example).run()
        app.button(key="tool-submit").click().run()
        assert app.session_state["tool-result"][1].executed is expected_effect
    assert app.session_state["tool-result"][1].analysis.action == "REQUIRE_CONFIRMATION"
    app.text_area(key="tool-send_email-body").set_value("New body").run()
    assert not any(b.key == "tool-confirm" for b in app.button)
    app.button(key="tool-submit").click().run()
    app.button(key="tool-confirm").click().run()
    assert app.session_state["tool-result"][1].executed
    assert app.session_state["tool-executor"].calls == ("read_document", "send_email")
    assert not any(b.key == "tool-confirm" for b in app.button)
    another = AppTest.from_file(backend.ROOT / "src/ai_security_gateway/dashboard/app.py").run()
    navigate(another, "tool")
    assert not another.session_state["tool-executor"].calls


def test_evaluation_and_fixed_red_team_report(dashboard):
    app, _ = dashboard
    navigate(app, "evaluation")
    clicked(app, "Запустить benchmark")
    assert not app.exception
    evaluation = app.session_state["evaluation_report"]
    assert set(evaluation.profiles) == {"multi_agent_rules", "legacy_rules"}
    assert all(p.coverage.processed == 64 for p in evaluation.profiles.values())
    assert app.get("download_button")
    navigate(app, "red_team")
    clicked(app, "Запустить проверки Phase 8")
    assert not app.exception
    red = app.session_state["red_report"]
    assert len(red.outcomes) == red.overall.cases == 132
    assert red.overall.asr_proxy.denominator == 88
    assert red.overall.mock_asr.denominator == 56
    assert red.real_llm_requests == 0
    assert app.get("download_button")
    app.selectbox[1].set_value(red.outcomes[-1].attack_id).run()
    assert red.outcomes[-1].attack_id in app.json[0].value
    navigate(app, "overview")
    assert any("132 / 132" == metric.value for metric in app.metric)
