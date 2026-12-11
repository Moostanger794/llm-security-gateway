from types import SimpleNamespace

import httpx
import pytest

from ai_security_gateway.agents.contracts import AgentRequest, TextSource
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


@pytest.mark.parametrize("status", [200, 413, 422, 500])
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
