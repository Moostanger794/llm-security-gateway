from types import SimpleNamespace

import httpx
import pytest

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


def test_launcher_keeps_origin_checks_without_network_discovery(monkeypatch):
    pytest.importorskip("streamlit")
    from streamlit.web.server.server_util import is_url_from_allowed_origins

    from ai_security_gateway.dashboard import launch

    def no_outbound_discovery():
        pytest.fail("The launcher must disable automatic IP discovery")

    def check_cli(*, args):
        assert is_url_from_allowed_origins("http://127.0.0.1:8501")
        assert not is_url_from_allowed_origins("http://off-origin.invalid")
        assert args[args.index("--server.enableCORS") + 1] == "true"
        assert args[args.index("--server.enableXsrfProtection") + 1] == "true"
        assert args[args.index("--browser.gatherUsageStats") + 1] == "false"

    monkeypatch.setattr(launch.net_util, "get_internal_ip", no_outbound_discovery)
    monkeypatch.setattr(launch.net_util, "get_external_ip", no_outbound_discovery)
    monkeypatch.setattr(launch.cli, "main", check_cli)
    launch.main()


@pytest.mark.parametrize("health_status", [200, 307])
def test_unverified_backend_cannot_receive_input(monkeypatch, health_status):
    seen = []

    def handle(request):
        seen.append((request.method, request.url.host, request.url.path))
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
    assert seen == [("GET", "127.0.0.1", "/health")]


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


@pytest.mark.parametrize("defect", ["empty", "wrong_kind", "profiles", "coverage", "breakdown"])
def test_evaluate_rejects_mismatched_http_reports(monkeypatch, defect):
    request = EvaluationRequest(kind="email")
    result = EvaluationAgent().evaluate(request)
    assert result.value is not None
    report = result.value.model_dump(mode="json")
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

    def handle(outgoing):
        if outgoing.url.path == "/health":
            return httpx.Response(
                200,
                json={"service": "Test", "version": "0.1.0", "status": "ok"},
                headers={AGENT_MODE_HEADER: "rules"},
            )
        return httpx.Response(
            200,
            json={
                "report": report,
                "trace": {"steps": [result.step.model_dump(mode="json")]},
            },
        )

    def client(**kwargs):
        return httpx.Client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(
        backend, "httpx", SimpleNamespace(Client=client, RequestError=httpx.RequestError)
    )
    with pytest.raises(backend.DashboardError, match="Отчёт benchmark"):
        backend.GatewayClient().evaluate(request)
