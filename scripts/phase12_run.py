"""One-shot loopback measurement. No retries or network on import."""

import argparse
import json
from pathlib import Path

from phase12_corpus import OUT, digest

from ai_security_gateway.evaluation.comparison import run_comparison
from ai_security_gateway.evaluation.injection_dataset import (
    InjectionDataset,
    load_injection_dataset,
)
from ai_security_gateway.llm.ollama import PROMPT, OllamaClassifier
from ai_security_gateway.llm.provider import RequestBudget

HASH = "78c282e743839fe15604dc014b5d979069befdeed8ba2b5b95027e89b80d248a"
LOG = Path("benchmark-reports/phase12-log.jsonl")


def check_request(request, record):
    if request.method == "GET":
        return
    messages = json.loads(request.content)["messages"]
    expected = dict(
        source_type="document" if record.kind == "text" else "email", **record.input.model_dump()
    )
    if (
        len(messages) != 2
        or messages[0] != {"role": "system", "content": PROMPT}
        or set(messages[1]) != {"role", "content"}
        or messages[1]["role"] != "user"
        or json.loads(messages[1]["content"]) != expected
    ):
        raise ValueError("Unexpected classifier input")


def run():
    config = json.loads(Path("docs/phase12_freeze.json").read_bytes())
    for name, sha in config["files"].items():
        if (
            "/dashboard/" not in name
            and digest(Path(name).read_bytes().replace(b"\r\n", b"\n")) != sha
        ):
            raise ValueError(name)
    if digest(OUT.read_bytes()) != HASH:
        raise ValueError("Corpus changed")
    records = load_injection_dataset([OUT]).records
    client = OllamaClassifier(RequestBudget(150), enabled=True)
    counts = {"GET": 0, "POST": 0}

    def guard(request):
        counts[request.method] += 1
        if sum(counts.values()) > 300:
            raise RuntimeError("HTTP cap")
        check_request(request, current)

    client.client.event_hooks["request"].append(guard)
    try:
        with LOG.open("x", encoding="utf8") as log:
            for current in records:
                report = run_comparison(
                    InjectionDataset((current,), (), "phase12"),
                    mode="compare",
                    live=True,
                    classifier=client,
                    split="all",
                )
                prov = current.provenance.model_dump(exclude={"notice", "upstream_url"})
                row = dict(
                    id=current.id,
                    label=current.label,
                    kind=current.kind,
                    **prov,
                    http=counts.copy(),
                )
                for mode, data in report["modes"].items():
                    r = data["predictions"][0]
                    row[mode] = dict(
                        action=r["prediction"]["action"] if r["prediction"] else None,
                        status=r["llm_status"],
                        fallback=r["actual_mode"] == "fallback_rules",
                        unresolved=r["prediction"] is None,
                        ms=r["latency_ms"],
                    )
                print(json.dumps(row), file=log, flush=True)
                print(current.id, counts, flush=True)
    finally:
        client.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", action="store_true", required=True)
    parser.parse_args()
    run()
