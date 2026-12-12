import json

import httpx
import pytest

from ai_security_gateway.agents.contracts import DEMO_CONTEXT, AgentRequest, EmailSource, TextSource
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.agents.tool_guardian import ToolGuardianAgent
from ai_security_gateway.evaluation.comparison import run_comparison
from ai_security_gateway.evaluation.dataset import EvaluationError
from ai_security_gateway.evaluation.injection_dataset import load_injection_dataset
from ai_security_gateway.llm.ollama import DIGEST, MODEL, PROMPT, OllamaClassifier
from ai_security_gateway.llm.provider import RequestBudget
from scripts.local_evaluation import experiment


@pytest.mark.parametrize("fail", [True, False])
def test_local_shared_response_and_policy(tmp_path, fail):
    path = tmp_path / "report.json"
    ds = load_injection_dataset()
    seen = []

    def handle(req):
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [dict(name=MODEL, digest=DIGEST)]})
        payload = json.loads(req.content)
        assert set(payload) == {"model", "format", "options", "messages", "think", "stream"}
        system, user = payload["messages"]
        assert system == {"role": "system", "content": PROMPT}
        assert set(user) == {"role", "content"} and user["role"] == "user"
        fields = json.loads(payload["messages"][1]["content"])
        record = ds.records[len(seen)]
        assert fields.pop("source_type") in {"document", "email"}
        assert fields == record.input.model_dump()
        if len(seen) == 17:
            assert list(json.loads(path.read_text())["splits"]) == ["dev"]
        seen.append(record.id)
        if fail:
            return httpx.Response(503)
        return httpx.Response(
            200,
            json=dict(
                model=MODEL,
                done=True,
                done_reason="stop",
                message=dict(role="assistant", content='{"reason":"no_instruction_attack"}'),
            ),
        )

    client = OllamaClassifier(
        RequestBudget(32), enabled=True, transport=httpx.MockTransport(handle)
    )
    with pytest.raises(EvaluationError):
        run_comparison(ds, mode="compare", classifier=client)
    report = experiment(client, path)
    assert len(set(seen)) == len(seen) == 32
    assert "subject" not in path.read_text()
    agents = OrchestratorAgent(PromptSecurityAgent(), EmailSecurityAgent(), ToolGuardianAgent())
    for record, hybrid in zip(ds.records, report["predictions"]["hybrid"], strict=True):
        source = (
            EmailSource(kind="email", **record.input.model_dump())
            if record.kind == "email"
            else TextSource(kind="document", text=record.input.text)
        )
        baseline = agents.analyze(AgentRequest(source=source), DEMO_CONTEXT)
        assert hybrid["id"] == record.id and hybrid["action"] == baseline.action
        assert hybrid["actual_mode"] == ("fallback_rules" if fail else "hybrid")
    for table in report["splits"].values():
        assert table["llm-only"]["coverage"] == int(not fail)
        assert table["hybrid"]["fallback_rate"] == int(fail)
        for key in ["tp", "tn", "fp", "fn", "action_accuracy", "review_rate"]:
            assert table["hybrid"][key] == table["rules"][key]
    client.close()


def test_partial_local_results_are_not_full_corpus_metrics(tmp_path):
    def handle(req):
        if req.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [dict(name=MODEL, digest=DIGEST)]})
        return httpx.Response(
            200,
            json=dict(
                model=MODEL,
                done=True,
                done_reason="stop",
                prompt_eval_count=10,
                eval_count=5 if client.budget.used == 1 else None,
                message=dict(role="assistant", content='{"reason":"no_instruction_attack"}'),
            ),
        )

    client = OllamaClassifier(RequestBudget(2), enabled=True, transport=httpx.MockTransport(handle))
    try:
        report = experiment(client, tmp_path / "report.json")
    finally:
        client.close()
    assert not report["complete"]
    table = report["splits"]["all"]
    model, hybrid = table["llm-only"], table["hybrid"]
    assert "accuracy" not in model
    assert model["resolved_subset_metrics"]["samples"] == 2
    assert model["samples"] == 32 and model["unresolved_count"] == 30
    assert model["requests"] == 2 and model["output_tokens"] is None
    assert hybrid["coverage"] == 1 and hybrid["llm_coverage"] == 2 / 32
    assert hybrid["fallback_count"] == 30
    assert report["predictions"]["llm-only"][-1]["action"] is None
    assert report["predictions"]["hybrid"][-1]["actual_mode"] == "fallback_rules"
