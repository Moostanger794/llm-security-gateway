import json

import httpx
import pytest

from ai_security_gateway.evaluation.comparison import run_comparison
from ai_security_gateway.evaluation.dataset import EvaluationError
from ai_security_gateway.evaluation.injection_dataset import load_injection_dataset
from ai_security_gateway.llm.ollama import DIGEST, MODEL, OllamaClassifier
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
    for table in report["splits"].values():
        assert table["llm-only"]["coverage"] == int(not fail)
        assert table["hybrid"]["fallback_rate"] == int(fail)
        for key in ["tp", "tn", "fp", "fn", "action_accuracy", "review_rate"]:
            assert table["hybrid"][key] == table["rules"][key]
    client.close()
