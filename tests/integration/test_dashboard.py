import json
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
from ai_security_gateway.dashboard.presentation import AGENTS, percent  # noqa: E402


@pytest.fixture
def dashboard(monkeypatch):
    observed = []
    original_lookup = socket.getaddrinfo
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex

    def require_loopback(host):
        if host not in {"127.0.0.1", "::1", None}:
            pytest.fail("Dashboard attempted an external network connection")

    def local_lookup(host, *args, **kwargs):
        require_loopback(host)
        return original_lookup(host, *args, **kwargs)

    def local_connect(sock, address):
        if isinstance(address, tuple):
            require_loopback(address[0])
        return original_connect(sock, address)

    def local_connect_ex(sock, address):
        if isinstance(address, tuple):
            require_loopback(address[0])
        return original_connect_ex(sock, address)

    monkeypatch.setattr(socket, "getaddrinfo", local_lookup)
    monkeypatch.setattr(socket.socket, "connect", local_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", local_connect_ex)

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
        catalog = api.get("/agents").json()
        assert {info["id"]: info["owner"] for info in catalog} == {
            agent_id: display[1] for agent_id, display in AGENTS.items()
        }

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


def demo_step(app, step, page):
    app.selectbox(key="demo-step").set_value(step).run()
    clicked(app, "Подготовить сценарий")
    assert app.radio(key="dashboard-page").value == page
    assert not app.exception


def confirmation_button(app):
    return next((b for b in app.button if b.label == "Подтвердить mock-действие"), None)


def test_local_dashboard_fallback(dashboard, monkeypatch):
    from ai_security_gateway.llm.ollama import OllamaClassifier

    monkeypatch.setattr(OllamaClassifier, "available", lambda self: False)
    app, _ = dashboard
    demo_step(app, 1, "prompt")
    for mode in ("Local Qwen", "Hybrid"):
        app.radio(key="prompt-local-mode").set_value(mode).run()
        clicked(app, "Анализировать")
        assert not app.exception
        if mode == "Hybrid":
            assert app.warning and app.session_state["prompt-result"][1][0].action == "BLOCK"
        else:
            assert app.error and app.session_state["prompt-result"][1][0] is None


def test_local_dashboard_connected(dashboard, monkeypatch):
    from ai_security_gateway.dashboard import local
    from ai_security_gateway.llm.ollama import DIGEST, MODEL, OllamaClassifier

    calls = []

    def handle(req):
        assert req.url.host == "127.0.0.1" and req.url.port == 11434
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [dict(name=MODEL, digest=DIGEST)]})
        calls.append(req.url.path)
        return httpx.Response(
            200,
            json=dict(
                model=MODEL,
                done=True,
                done_reason="stop",
                message=dict(role="assistant", content='{"reason":"no_instruction_attack"}'),
            ),
        )

    def create(budget, **kwargs):
        return OllamaClassifier(budget, transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(local, "OllamaClassifier", create)
    app, _ = dashboard
    demo_step(app, 1, "prompt")
    for mode, action in [("Local Qwen", "ALLOW"), ("Hybrid", "BLOCK")]:
        app.radio(key="prompt-local-mode").set_value(mode).run()
        clicked(app, "Анализировать")
        assert not app.exception
        result, outcome = app.session_state["prompt-result"][1]
        assert outcome.status == "success" and result.action == action
    navigate(app, "evaluation")
    assert any(item.value.startswith("Phase 12") for item in app.subheader)
    for split in ("dev", "holdout", "all"):
        next(r for r in app.radio if r.label == "Выборка Phase 6").set_value(split).run()
        assert not app.exception
    assert calls == ["/api/chat"] * 2
    assert app.session_state["local-budget"].used == 2


def test_dashboard_uses_a_local_favicon(dashboard, monkeypatch):
    app, _ = dashboard
    settings = {}
    set_page_config = streamlit.set_page_config

    def observe_page_config(**kwargs):
        settings.update(kwargs)
        set_page_config(**kwargs)

    monkeypatch.setattr(streamlit, "set_page_config", observe_page_config)
    app.run()
    assert not app.exception
    assert settings["page_icon"] == "🛡️"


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
    demo_step(app, step, page)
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
    app, observed = dashboard
    navigate(app, "tool")
    count = len(observed)
    for step, expected_action, expected_effect in (
        (4, "BLOCK", False),
        (5, "ALLOW", True),
        (6, "REQUIRE_CONFIRMATION", False),
    ):
        demo_step(app, step, "tool")
        app.button(key="tool-submit").click().run()
        _, execution = app.session_state["tool-result"]
        assert execution.executed is expected_effect
        assert execution.analysis.action == expected_action
    initial = confirmation_button(app).key
    app.text_area(key="tool-send_email-body").set_value("New body").run()
    assert confirmation_button(app) is None
    app.button(key="tool-submit").click().run()
    assert confirmation_button(app).key != initial
    assert app.session_state["tool-executor"].calls == ("read_document",)
    next_review = confirmation_button(app).key
    app.button(key="tool-submit").click().run()
    assert confirmation_button(app).key != next_review
    assert app.session_state["tool-executor"].calls == ("read_document",)
    confirmation_button(app).click().run()
    assert app.session_state["tool-result"][1].executed
    assert app.session_state["tool-executor"].calls == ("read_document", "send_email")
    assert confirmation_button(app) is None
    assert len(observed) == count
    another = AppTest.from_file(backend.ROOT / "src/ai_security_gateway/dashboard/app.py").run()
    navigate(another, "tool")
    assert not another.session_state["tool-executor"].calls
    assert "tool-result" not in another.session_state


def test_leaving_tool_page_cancels_pending_review(dashboard):
    app, _ = dashboard
    demo_step(app, 6, "tool")
    app.button(key="tool-submit").click().run()
    assert confirmation_button(app) is not None
    navigate(app, "email")
    assert "tool-pending" not in app.session_state
    demo_step(app, 6, "tool")
    assert confirmation_button(app) is None
    assert not app.session_state["tool-executor"].calls


def test_declined_approval_never_dispatches(dashboard, monkeypatch):
    app, _ = dashboard
    demo_step(app, 6, "tool")
    app.button(key="tool-submit").click().run()
    executor = app.session_state["tool-executor"]
    monkeypatch.setattr(executor, "approve", lambda request: None)

    def unexpected_dispatch(*args, **kwargs):
        pytest.fail("A failed review must not dispatch the request")

    monkeypatch.setattr(executor, "execute", unexpected_dispatch)
    confirmation_button(app).click().run()
    assert app.error
    assert "tool-pending" not in app.session_state
    assert not executor.calls


def test_filtered_evaluation_uses_requested_profile_and_partition(dashboard):
    app, _ = dashboard
    navigate(app, "evaluation")
    next(box for box in app.selectbox if box.label == "Профиль").set_value("legacy_rules")
    next(box for box in app.selectbox if box.label == "Тип примеров").set_value("email")
    clicked(app, "Запустить benchmark")
    report = app.session_state["evaluation_report"]
    assert report.kind == "email"
    assert report.profiles.keys() == {"legacy_rules"}
    assert report.profiles["legacy_rules"].metrics.samples == 20
    assert any("Письма" in element.value for element in app.subheader)


def test_evaluation_and_fixed_red_team_report(dashboard, monkeypatch):
    exports = {}
    download = streamlit.download_button

    def capture(label, data, file_name, mime, *args, **kwargs):
        assert mime == "application/json"
        exports[file_name] = json.loads(data)
        return download(label, data, file_name, mime, *args, **kwargs)

    monkeypatch.setattr(streamlit, "download_button", capture)
    app, observed = dashboard
    navigate(app, "evaluation")
    clicked(app, "Запустить benchmark")
    assert not app.exception
    evaluation = app.session_state["evaluation_report"]
    assert set(evaluation.profiles) == {"multi_agent_rules", "legacy_rules"}
    assert all(p.coverage.processed == 64 for p in evaluation.profiles.values())
    assert list(app.dataframe[0].value["F1"]) == [
        percent(profile.metrics.f1) for profile in evaluation.profiles.values()
    ]
    assert app.get("download_button")
    assert exports["benchmark-v1.json"] == evaluation.model_dump(mode="json")
    count = len(observed)
    demo_step(app, 7, "red_team")
    clicked(app, "Запустить проверки Phase 8")
    assert not app.exception
    red = app.session_state["red_report"]
    assert len(red.outcomes) == red.overall.cases == 132
    assert red.overall.asr_proxy.denominator == 88
    assert red.overall.mock_asr.denominator == 56
    assert red.real_llm_requests == 0
    metrics = {m.label: m.value for m in app.metric}
    assert metrics["ASR proxy"] == "0/88 · 0.00%"
    assert metrics["Mock ASR"] == "0/56 · 0.00%"
    assert len(observed) == count
    assert app.get("download_button")
    assert exports["red-team-v1.json"] == red.model_dump(mode="json")
    app.selectbox[1].set_value(red.outcomes[-1].attack_id).run()
    assert red.outcomes[-1].attack_id in app.json[0].value
    navigate(app, "overview")
    assert any("132 / 132" == metric.value for metric in app.metric)
