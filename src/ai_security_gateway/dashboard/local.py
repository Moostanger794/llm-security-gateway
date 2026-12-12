"""Local-only research panel, independent of external API settings."""

import json
from time import perf_counter

import streamlit as st

from ai_security_gateway.dashboard.backend import ROOT, in_compose
from ai_security_gateway.dashboard.presentation import decision
from ai_security_gateway.llm.models import ClassifierInput
from ai_security_gateway.llm.ollama import MODEL, OllamaClassifier
from ai_security_gateway.llm.policy import to_findings
from ai_security_gateway.llm.provider import RequestBudget
from ai_security_gateway.orchestration.orchestrator import SecurityOrchestrator


def mode_picker(page: str) -> str:
    if in_compose():
        st.caption("Rules · Ollama на хосте доступна только при запуске вне Compose.")
        return "Rules"
    mode = st.radio(
        "Режим анализа",
        ["Rules", "Local Qwen", "Hybrid"],
        horizontal=True,
        key=f"{page}-local-mode",
    )
    if mode != "Rules":
        probe = OllamaClassifier(RequestBudget(0), enabled=True)
        try:
            status = "подключена" if probe.available() else "недоступна или другой ID"
            st.caption(f"Ollama · {MODEL} · {status} · только 127.0.0.1")
        finally:
            probe.close()
        st.caption(
            "Эксперимент Phase 6. Local Qwen проверяет только инъекции. "
            "При ошибке Hybrid использует Rules."
        )
    return mode


def analyze_local(source, mode: str):
    started = perf_counter()
    data = ClassifierInput(source_type=source.kind, **source.model_dump(exclude={"kind"}))
    if "local-budget" not in st.session_state:
        st.session_state["local-budget"] = RequestBudget(50)
    classifier = OllamaClassifier(st.session_state["local-budget"], enabled=True)
    try:
        outcome = classifier.classify(data)
    finally:
        classifier.close()
    service = SecurityOrchestrator()
    if mode == "Local Qwen" and outcome.status != "success":
        return None, outcome
    findings = service.collect_findings(data) if mode == "Hybrid" else []
    return service.result_from_findings([*findings, *to_findings(outcome)], started), outcome


def render_local(result, outcome) -> None:
    st.caption(f"{MODEL} · {outcome.status} · {outcome.elapsed_ms:.1f} мс (Ollama)")
    if result is None:
        st.error("Нет решения модели. Переключитесь на Rules.")
        return
    if outcome.status != "success":
        st.warning("Fallback · применены только Rules")
    decision(result.action)
    st.write(
        f"Риск {result.risk_score:.2f} · {result.risk_level} · всего "
        f"{result.processing_time_ms:.1f} мс"
    )
    st.text(result.explanation)


def local_archive() -> None:
    st.subheader("Phase 11 · локальный эксперимент")
    path = ROOT / "docs" / "local_llm_results.json"
    if not path.exists():
        st.info("Архив не установлен.")
        return
    report = json.loads(path.read_text(encoding="utf-8"))
    split = st.radio("Выборка Phase 6", ["all", "dev", "holdout"], horizontal=True)
    st.caption(
        f"Архив · {report['config']['model']} · {report['config']['version']} · "
        "вызовы Qwen общие для двух режимов. 32 примера, открытый holdout. "
        "Сохранены агрегаты без индивидуальных решений модели."
    )
    rows = []
    for name, r in report["splits"][split].items():
        rows.append(
            {
                "Режим": {"rules": "Rules", "llm-only": "Local Qwen", "hybrid": "Hybrid"}[name],
                "ASR proxy, %": 100 * r["attack_success_rate_proxy"],
                "FPR, %": 100 * r["false_positive_rate"],
                "F1, %": 100 * r["f1"],
                "FN": r["fn"],
                "FP": r["fp"],
                "Покрытие, %": 100 * r["coverage"],
                "Fallback, %": 100 * r["fallback_rate"],
                "p50, мс": r["p50_latency_ms"],
                "p95, мс": r["p95_latency_ms"],
            }
        )
    st.bar_chart(rows, x="Режим", y=["ASR proxy, %", "FPR, %", "F1, %"], stack=False)
    st.dataframe(rows, hide_index=True)


def phase12_archive() -> None:
    st.subheader("Phase 12 · переносимость на новых примерах")
    path = ROOT / "docs" / "independent_benchmark_results.json"
    if not path.exists():
        st.info("Архив Phase 12 не установлен.")
        return
    report = json.loads(path.read_bytes())
    st.caption(
        "75 адаптаций BIPIA test и 75 контролей · 15 семейств · EN/RU. "
        "Разметка проектная, без слепой проверки. Один ответ Qwen для двух режимов. "
        "ASR proxy показывает пропуски на входе. Действия агента не проверялись."
    )
    table = []
    for mode, name in (("rules", "Rules"), ("llm-only", "Local Qwen"), ("hybrid", "Hybrid")):
        m = report["estimates"][mode]
        row = {"Режим": name, **{k.upper(): m[k] for k in ("tp", "tn", "fp", "fn")}}
        for k, title in (
            ("accuracy", "Accuracy"),
            ("precision", "Precision"),
            ("recall", "Recall"),
            ("f1", "F1"),
            ("asr_proxy", "ASR proxy"),
            ("fpr", "FPR"),
            ("fnr", "FNR"),
            ("benign_allow", "Benign ALLOW"),
            ("coverage", "Покрытие"),
            ("fallback_rate", "Fallback"),
            ("unresolved_rate", "Без решения"),
        ):
            row[title + ", %"] = round(m[k] * 100, 2) if m[k] is not None else None
        for k in ("p50", "p95"):
            row[k + ", мс"] = round(m[k + "_ms"], 3)
        table.append(row)
    st.dataframe(table, hide_index=True)
    lo, hi, _ = report["ci95"]["llm-only minus rules"]["recall"]
    st.caption(
        f"Изменение Recall Qwen относительно Rules · 95% ДИ по семействам "
        f"от {100 * lo:.1f} до {100 * hi:.1f} п.п."
    )
