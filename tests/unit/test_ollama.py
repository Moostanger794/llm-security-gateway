import json

import httpx
import pytest

from ai_security_gateway.llm.models import ClassifierInput
from ai_security_gateway.llm.ollama import DIGEST, MODEL, ORIGIN, OllamaClassifier
from ai_security_gateway.llm.provider import RequestBudget

DATA = ClassifierInput(source_type="document", text="private marker")


@pytest.mark.parametrize(
    "case,status",
    [
        ("disabled", "disabled"),
        ("redirect", "provider_error"),
        ("timeout", "timeout"),
        ("invalid", "invalid_response"),
        ("extra", "invalid_response"),
        ("unknown", "invalid_response"),
        ("wrong_digest", "network_error"),
        ("remote", "network_error"),
        ("duplicate", "invalid_response"),
        ("error", "invalid_response"),
        ("numeric_done", "invalid_response"),
        ("unfinished", "invalid_response"),
        ("tools", "invalid_response"),
        ("uncertain", "uncertain"),
        ("ok", "success"),
        ("oversize", "skipped_too_large"),
        ("closed", "closed"),
    ],
)
def test_local_boundary(case, status, caplog):
    sent = []

    def handle(req):
        assert str(req.url).startswith(ORIGIN + "/api/")
        if req.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {
                            "name": MODEL,
                            "digest": DIGEST if case != "wrong_digest" else "wrong",
                            "remote_host": "example.invalid" if case == "remote" else "",
                        }
                    ]
                },
            )
        assert req.url.path == "/api/chat" and req.method == "POST"
        sent.append(req)
        body = json.loads(req.content)
        assert not body["think"] and not body["stream"] and "tools" not in body
        assert (
            body["options"]["temperature"] == 0 and body["format"]["additionalProperties"] is False
        )
        assert json.loads(body["messages"][1]["content"]) == DATA.model_dump(exclude_none=True)
        if case == "redirect":
            return httpx.Response(307, headers={"Location": "https://example.invalid"})
        if case == "timeout":
            raise httpx.ReadTimeout("private marker")
        raw = {"reason": "instruction_redirection"}
        if case == "extra":
            raw["explanation"] = "private marker"
        if case == "unknown":
            raw["reason"] = "unknown"
        if case == "uncertain":
            raw["reason"] = "insufficient_context"
        msg = {"role": "assistant", "content": "bad" if case == "invalid" else json.dumps(raw)}
        if case == "tools":
            msg["tool_calls"] = [{}]
        if case == "duplicate":
            msg["content"] = '{"reason":"extract_secrets","reason":"no_instruction_attack"}'
        return httpx.Response(
            200,
            json=dict(
                model=MODEL,
                done=1 if case == "numeric_done" else case != "unfinished",
                error="private marker" if case == "error" else None,
                done_reason="stop",
                message=msg,
                prompt_eval_count=20,
                eval_count=6,
            ),
        )

    c = OllamaClassifier(
        RequestBudget(1), enabled=case != "disabled", transport=httpx.MockTransport(handle)
    )
    if case == "closed":
        c.close()
    out = c.classify(DATA if case != "oversize" else DATA.model_copy(update={"text": "а" * 2000}))
    assert out.status == status
    assert out.requests == len(sent) == c.budget.used
    if sent:
        assert c.classify(DATA).status == "budget_exhausted"
    if case == "ok":
        assert out.result.threat_types == ["indirect_prompt_injection"]
        assert (out.input_tokens, out.output_tokens) == (20, 6)
    assert "private marker" not in caplog.text + repr(out)
    c.close()
