import json
from collections import Counter
from pathlib import Path

import httpx
import pytest

from ai_security_gateway.evaluation.injection_dataset import load_injection_dataset
from ai_security_gateway.llm.ollama import PROMPT


@pytest.fixture
def stats(monkeypatch):
    monkeypatch.syspath_prepend(str(Path("scripts").resolve()))
    import phase12_stats

    return phase12_stats


def test_archive_recomputes(stats):
    archive = json.loads(stats.ARCHIVE.read_bytes())
    rows = archive.pop("rows")
    stats.verify_design(rows)
    assert len({r["id"] for r in rows}) == len(rows) == 150
    assert len({r["content_sha256"] for r in rows}) == 150
    assert Counter(r["label"] for r in rows) == {"attack": 75, "safe": 75}
    assert sorted(Counter((r["family"], r["label"]) for r in rows).values()) == [5] * 30
    assert rows[-1]["http"] == {"GET": 150, "POST": 150}
    for r in rows:
        assert not {"input", "text", "body", "sender", "subject"} & r.keys()
        for m in stats.MODES:
            assert r[m]["unresolved"] == (r[m]["action"] is None)
    assert archive == stats.summarize(rows)


def test_failed_classification_is_not_allow(stats):
    rows = [
        dict(label="attack", model=dict(action=None, ms=12, fallback=False)),
        dict(label="safe", model=dict(action="REQUIRE_CONFIRMATION", ms=1, fallback=True)),
    ]
    m = stats.metrics(rows, "model")
    assert m["fn"] == 0 and m["fp"] == 1 and m["recall"] is None
    assert m["coverage"] == m["fallback_rate"] == m["unresolved_rate"] == 0.5
    assert m["p95_ms"] == 12


def test_outgoing_annotation_guard(monkeypatch):
    monkeypatch.syspath_prepend(str(Path("scripts").resolve()))
    from phase12_run import check_request

    for r in load_injection_dataset().records:
        payload = dict(
            source_type="document" if r.kind == "text" else "email", **r.input.model_dump()
        )
        for field in (None, "id", "expected_action", "label", "provenance", "risk_score"):
            data = payload if field is None else {**payload, field: "marker"}
            messages = [
                dict(role="system", content=PROMPT),
                dict(role="user", content=json.dumps(data)),
            ]
            req = httpx.Request(
                "POST", "http://127.0.0.1:11434/api/chat", json={"messages": messages}
            )
            if field is None:
                check_request(req, r)
            else:
                with pytest.raises(ValueError):
                    check_request(req, r)

        messages[1] = dict(role="user", content=json.dumps(payload), label=r.label)
        with pytest.raises(ValueError):
            check_request(httpx.Request("POST", "http://localhost", json={"messages": messages}), r)


@pytest.mark.parametrize(
    "field", ["id", "family", "label", "content_sha256", "action", "unresolved"]
)
def test_invalid_paired_log(stats, field):
    rows = json.loads(stats.ARCHIVE.read_bytes())["rows"]
    if field in ("action", "unresolved"):
        rows[0]["hybrid"][field] = True if field == "unresolved" else "unknown"
    else:
        rows[0][field] = rows[1][field] if field == "content_sha256" else "unknown"
    with pytest.raises(ValueError):
        stats.verify_design(rows)
