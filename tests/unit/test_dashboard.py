import json
from types import SimpleNamespace

import httpx
import pytest

from ai_security_gateway import __version__
from ai_security_gateway.agents.contracts import AgentRequest, TextSource
from ai_security_gateway.agents.evaluation import EvaluationAgent, EvaluationRequest
from ai_security_gateway.api.agent_routes import AGENT_MODE_HEADER
from ai_security_gateway.dashboard import backend
from ai_security_gateway.evaluation.red_team.models import Rate


def test_archived_corpora_are_distinct():
    pytest.importorskip("streamlit")
    pytest.importorskip("plotly")
    from ai_security_gateway.dashboard.reports import archived_metrics

    legacy = archived_metrics("legacy")
    injection = archived_metrics("injection")
    assert legacy is not None and legacy.samples == 64
    assert injection is not None and injection.samples == 32
    assert archived_metrics("red_team") is None


def test_zero_denominator_is_not_zero_percent():
    pytest.importorskip("streamlit")
    pytest.importorskip("plotly")
    from ai_security_gateway.dashboard.reports import red_rate

    summary = SimpleNamespace(mock_asr=Rate(numerator=0, denominator=0, value=None))
    assert red_rate(summary, "mock_asr") == "0/0 · —"


@pytest.mark.parametrize(("mode", "bind"), [("0", "127.0.0.1"), ("1", "0.0.0.0")])
def test_launcher_keeps_origin_checks_without_network_discovery(monkeypatch, mode, bind):
    pytest.importorskip("streamlit")
    from streamlit.web.server.server_util import is_url_from_allowed_origins

    from ai_security_gateway.dashboard import launch

    def no_outbound_discovery():
        pytest.fail("The launcher must disable automatic IP discovery")

    def check_cli(*, args):
        assert args[args.index("--server.address") + 1] == bind
        assert is_url_from_allowed_origins("http://127.0.0.1:8501")
        assert not is_url_from_allowed_origins("http://off-origin.invalid")
        assert args[args.index("--server.enableCORS") + 1] == "true"
        assert args[args.index("--server.enableXsrfProtection") + 1] == "true"
        assert args[args.index("--browser.gatherUsageStats") + 1] == "false"

    monkeypatch.setenv("GATEWAY_COMPOSE", mode)
    monkeypatch.setattr(launch.net_util, "get_internal_ip", no_outbound_discovery)
    monkeypatch.setattr(launch.net_util, "get_external_ip", no_outbound_discovery)
    monkeypatch.setattr(launch.cli, "main", check_cli)
    launch.main()


@pytest.mark.parametrize("health_status", [200, 307, "missing_status"])
@pytest.mark.parametrize(
    ("mode", "host"), [("0", "127.0.0.1"), ("1", "backend"), ("http://example.test", "127.0.0.1")]
)
def test_unverified_backend_cannot_receive_input(monkeypatch, health_status, mode, host):
    monkeypatch.setenv("GATEWAY_COMPOSE", mode)
    seen = []

    def handle(request):
        seen.append((request.method, request.url.host, request.url.path))
        if health_status == "missing_status":
            return httpx.Response(
                200,
                headers={AGENT_MODE_HEADER: "rules"},
                json={"service": "Test", "version": __version__},
            )
        return httpx.Response(health_status, headers={"Location": "https://example.test"})

    def client(**kwargs):
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return httpx.Client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(
        backend, "httpx", SimpleNamespace(Client=client, RequestError=httpx.RequestError)
    )
    request = AgentRequest(source=TextSource(kind="document", text="Demo"))
    with pytest.raises(backend.DashboardError):
        backend.GatewayClient().analyze(request)
    assert seen == [("GET", host, "/health")]


@pytest.mark.parametrize("status", [200, 409, 413, 422, 500, 503])
def test_client_redacts_upstream_errors(monkeypatch, status):
    def handle(request):
        return httpx.Response(
            status, headers={AGENT_MODE_HEADER: "rules"}, json={"secret": "private value"}
        )

    def client(**kwargs):
        return httpx.Client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(
        backend, "httpx", SimpleNamespace(Client=client, RequestError=httpx.RequestError)
    )
    with pytest.raises(backend.DashboardError) as error:
        backend.GatewayClient().health()
    assert "private value" not in str(error.value)


@pytest.mark.parametrize(
    "defect",
    [
        "empty",
        "wrong_kind",
        "profiles",
        "coverage",
        "breakdown",
        "labels",
        "trace",
        "unequal",
        "different_kinds",
    ],
)
def test_evaluate_rejects_mismatched_http_reports(monkeypatch, defect):
    request = EvaluationRequest(kind=None if defect in {"unequal", "different_kinds"} else "email")
    result = EvaluationAgent().evaluate(request)
    assert result.value is not None
    report = result.value.model_dump(mode="json")
    steps = [result.step.model_dump(mode="json")]
    profile = report["profiles"]["legacy_rules"]
    match defect:
        case "empty":
            report["profiles"].clear()
        case "wrong_kind":
            report["kind"] = "prompt"
        case "profiles":
            del report["profiles"]["multi_agent_rules"]
        case "coverage":
            profile["coverage"]["processed"] -= 1
        case "breakdown":
            profile["by_kind"].clear()
        case "labels":
            profile["metrics"]["attacks"] -= 1
            profile["metrics"]["safe"] += 1
        case "trace":
            steps.clear()
        case "unequal" | "different_kinds":
            # Each individual profile has genuine 100% coverage on its own selection.
            email = EvaluationAgent().evaluate(EvaluationRequest(kind="email")).value
            report["profiles"]["legacy_rules"] = email.profiles["legacy_rules"].model_dump(
                mode="json"
            )
            if defect == "different_kinds":
                url = EvaluationAgent().evaluate(EvaluationRequest(kind="url")).value
                report["profiles"]["multi_agent_rules"] = url.profiles[
                    "multi_agent_rules"
                ].model_dump(mode="json")

    def handle(outgoing):
        if outgoing.url.path == "/health":
            return httpx.Response(
                200,
                json={"service": "Test", "version": __version__, "status": "ok"},
                headers={AGENT_MODE_HEADER: "rules"},
            )
        return httpx.Response(
            200,
            json={
                "report": report,
                "trace": {"steps": steps},
            },
        )

    def client(**kwargs):
        return httpx.Client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(
        backend, "httpx", SimpleNamespace(Client=client, RequestError=httpx.RequestError)
    )
    with pytest.raises(backend.DashboardError, match="Отчёт benchmark"):
        backend.GatewayClient().evaluate(request)


@pytest.mark.parametrize("defect", ["missing", "action", "failure", "partial", "veto", "source"])
def test_dashboard_rejects_allow_with_inconsistent_trace(client, monkeypatch, defect):
    request = AgentRequest(source=TextSource(kind="document", text="Review the meeting note."))
    body = client.post("/agents/analyze", json=request.model_dump()).json()
    assert body["action"] == "ALLOW"
    steps = body["trace"]["steps"]
    match defect:
        case "missing":
            steps.clear()
        case "action":
            steps[-1]["action"] = "BLOCK"
        case "failure":
            steps[0]["status"] = "error"
        case "partial":
            del steps[0]
        case "veto":
            steps[0]["action"] = "BLOCK"
        case "source":
            body["security"]["action"] = "BLOCK"
    gateway = backend.GatewayClient()
    monkeypatch.setattr(gateway, "health", lambda: None)
    result = backend.AgentResponse.model_validate_json(json.dumps(body))
    monkeypatch.setattr(gateway, "_request", lambda *args, **kwargs: result)
    with pytest.raises(backend.DashboardError, match="trace"):
        gateway.analyze(request)
