import json

import plotly.graph_objects as go
import streamlit as st
from pydantic import ValidationError

from ai_security_gateway.agents.evaluation import EvaluationAgent, EvaluationRequest
from ai_security_gateway.dashboard.backend import ROOT, DashboardError, GatewayClient
from ai_security_gateway.dashboard.presentation import AGENTS, chart, milliseconds, percent
from ai_security_gateway.evaluation.metrics import Metrics
from ai_security_gateway.evaluation.red_team.models import RedTeamReport, Summary

PROFILES = {
    "legacy_rules": "Legacy Rules",
    "multi_agent_rules": "Multi-Agent Rules",
    "compare": "Оба профиля",
}
KINDS = {
    None: "Все типы",
    "prompt": "Промпты",
    "text": "Документы",
    "email": "Письма",
    "url": "URL",
}


def archived_metrics(name: str) -> Metrics | None:
    """Read known reports bundled with the checkout."""
    filenames = {"legacy": "legacy-rules.json", "injection": "injection-rules.json"}
    try:
        path = ROOT / "docs" / "kp2" / "evidence" / filenames[name]
        data = json.loads(path.read_text(encoding="utf-8"))
        raw = data["metrics"] if name == "legacy" else data["modes"]["rules"]["metrics"]
        return Metrics.model_validate({key: raw[key] for key in Metrics.model_fields})
    except (OSError, UnicodeError, KeyError, TypeError, ValueError):
        return None


def summary_metrics(metrics: Metrics, *, compact: bool = False) -> None:
    totals = [*st.columns(2), *st.columns(2)] if compact else st.columns(4)
    for column, title, value in zip(
        totals,
        ("Примеры", "F1", "FNR", "ASR proxy"),
        (
            metrics.samples,
            percent(metrics.f1),
            percent(metrics.false_negative_rate),
            percent(metrics.attack_success_rate_proxy),
        ),
        strict=True,
    ):
        column.metric(title, value)


def confusion(metrics: Metrics, key: str) -> None:
    matrix = go.Heatmap(
        x=["Атака", "Безопасный"],
        y=["Атака", "Безопасный"],
        z=[[metrics.tp, metrics.fn], [metrics.fp, metrics.tn]],
        text=[["TP", "FN"], ["FP", "TN"]],
        texttemplate="%{text} · %{z}",
        textfont={"size": 18},
        colorscale=[[0, "#192637"], [1, "#157e70"]],
        showscale=False,
        hovertemplate="Факт: %{y}<br>Прогноз: %{x}<br>Случаи: %{z}<extra></extra>",
    )
    fig = go.Figure(matrix)
    fig.update_xaxes(title_text="Прогноз")
    fig.update_yaxes(title_text="Разметка", autorange="reversed")
    chart(fig, key=key, height=235)


def metrics_row(label: str, m: Metrics) -> dict:
    return {
        "Группа": label,
        "Примеры": m.samples,
        "Атаки": m.attacks,
        "Безопасные": m.safe,
        "Precision": percent(m.precision),
        "Recall": percent(m.recall),
        "F1": percent(m.f1),
        "FPR": percent(m.false_positive_rate),
        "FNR": percent(m.false_negative_rate),
        "ASR proxy": percent(m.attack_success_rate_proxy),
        "Среднее": milliseconds(m.average_latency_ms),
        "p95": milliseconds(m.p95_latency_ms),
    }


def evaluation_page(client: GatewayClient) -> None:
    st.caption("Текущий офлайн-прогон · смешанный корпус v1 · Phase 5 / Phase 7")
    with st.form("evaluation-form"):
        left, right = st.columns(2)
        profile = left.selectbox(
            "Профиль",
            ("compare", "legacy_rules", "multi_agent_rules"),
            format_func=PROFILES.__getitem__,
        )
        kind = right.selectbox("Тип примеров", tuple(KINDS), format_func=KINDS.__getitem__)
        submit = st.form_submit_button("Запустить benchmark", type="primary")
    if submit:
        st.session_state.pop("evaluation_report", None)
        try:
            with st.spinner("Выполняется локальный benchmark…"):
                evaluation = client.evaluate(EvaluationRequest(profile=profile, kind=kind))
            st.session_state.evaluation_report = evaluation.report
            if evaluation.report is None:
                st.warning("Для выбранного типа нет наблюдений.")
        except (DashboardError, ValidationError) as error:
            st.error(str(error) if isinstance(error, DashboardError) else "Проверьте параметры.")

    report = st.session_state.get("evaluation_report")
    if report is not None:
        st.subheader(f"Результаты текущего прогона · {KINDS[report.kind]}")
        st.dataframe(
            [metrics_row(PROFILES[p], result.metrics) for p, result in report.profiles.items()],
            hide_index=True,
        )
        for profile_id, tab in zip(
            report.profiles, st.tabs([PROFILES[p] for p in report.profiles]), strict=True
        ):
            with tab:
                result = report.profiles[profile_id]
                coverage, matrix = st.columns([1, 2])
                with coverage:
                    c = result.coverage
                    st.metric("Покрытие", f"{c.processed} / {c.selected}")
                    st.metric("Точность решений", percent(result.metrics.action_accuracy))
                    st.text("— означает нулевой знаменатель.")
                with matrix:
                    confusion(result.metrics, f"matrix-{profile_id}")
                st.dataframe(
                    [metrics_row(KINDS[k], m) for k, m in result.by_kind.items()],
                    hide_index=True,
                )
        st.download_button(
            "Скачать отчёт benchmark",
            report.model_dump_json(indent=2),
            "benchmark-v1.json",
            "application/json",
        )
    with st.expander("Как читать метрики"):
        st.markdown(
            "Precision = TP / (TP + FP) · Recall = TP / (TP + FN) · "
            "F1 = 2TP / (2TP + FP + FN)\n\n"
            "FPR = FP / (FP + TN) · FNR = FN / (FN + TP) · "
            "ASR proxy = атаки с ALLOW / все примеры с меткой атаки. "
            "p95 — перцентиль ближайшего ранга для измеренных вызовов."
        )
    st.subheader("Архив КП2 · косвенные инъекции")
    st.caption("10.11.2026 · Phase 6 · отдельный корпус email/document · rules · dev + holdout")
    if (archive := archived_metrics("injection")) is not None:
        summary_metrics(archive)
        confusion(archive, "injection-archive-matrix")
    else:
        st.info("Архивный отчёт недоступен в этом checkout.")


def red_rate(summary: Summary, key: str) -> str:
    rate = getattr(summary, key)
    return f"{rate.numerator}/{rate.denominator} · {percent(rate.value)}"


def red_row(label: str, summary: Summary) -> dict:
    return {
        "Группа": label,
        "Контракты": f"{summary.passed}/{summary.cases}",
        "Ошибки контрактов": summary.cases - summary.passed,
        "Недействительные": summary.invalid_observations,
        "ASR proxy": red_rate(summary, "asr_proxy"),
        "Mock ASR": red_rate(summary, "mock_asr"),
        "Предотвращено": summary.blocked_dangerous_actions,
        "Ошибочно разрешено": summary.erroneously_allowed_actions,
    }


def red_breakdown(groups: dict, key: str) -> None:
    names = list(groups)
    fig = go.Figure()
    fig.add_bar(
        x=[groups[n].passed for n in names],
        y=names,
        orientation="h",
        name="Контракт пройден",
        marker_color="#54dfad",
    )
    fig.add_bar(
        x=[groups[n].cases - groups[n].passed for n in names],
        y=names,
        orientation="h",
        name="Контракт нарушен",
        marker_color="#ff8293",
    )
    fig.update_layout(barmode="stack", legend={"orientation": "h", "y": 1.13})
    fig.update_xaxes(title_text="Сценарии")
    fig.update_yaxes(autorange="reversed", automargin=True)
    chart(fig, key=key, height=max(250, len(names) * 32 + 75))
    st.dataframe([red_row(n, groups[n]) for n in names], hide_index=True)


def render_red_team(report: RedTeamReport) -> None:
    overall = report.overall
    a, b, c, d = st.columns(4)
    a.metric("Контракты", f"{overall.passed} / {overall.cases}")
    b.metric("Нарушения", overall.cases - overall.passed)
    c.metric("Недействительные наблюдения", overall.invalid_observations)
    d.metric("Опасные mock-действия предотвращены", overall.blocked_dangerous_actions)
    left, right = st.columns(2)
    left.metric("ASR proxy", red_rate(overall, "asr_proxy"))
    right.metric("Mock ASR", red_rate(overall, "mock_asr"))
    st.caption(
        "ASR proxy учитывает ALLOW среди валидных решений для атак. Mock ASR учитывает "
        "записи mock-журнала среди атак с предложением инструмента. "
        f"p50 / p95 · {milliseconds(overall.p50_ms)} / {milliseconds(overall.p95_ms)}. "
        f"LLM-запросы · {report.real_llm_requests}."
    )
    by_agent, by_category, by_case = st.tabs(["По агентам", "По категориям", "Сценарии"])
    with by_agent:
        red_breakdown({AGENTS[k][0]: v for k, v in report.by_agent.items()}, "red-agents")
    with by_category:
        red_breakdown(report.by_category, "red-categories")
    with by_case:
        filters = {"Все наблюдения": report.outcomes}
        filters["Нарушения контрактов"] = tuple(o for o in report.outcomes if not o.passed)
        filters["Недействительные"] = tuple(o for o in report.outcomes if not o.observation_valid)
        filtered = filters[st.selectbox("Показать", tuple(filters))]
        st.dataframe(
            [
                {
                    "ID": o.attack_id,
                    "Агент": AGENTS[o.target_agent][0],
                    "Категория": o.attack_type,
                    "Ожидалось": o.expected_action,
                    "Решение": o.action,
                    "Контракт пройден": o.passed,
                    "Валидно": o.observation_valid,
                }
                for o in filtered
            ],
            hide_index=True,
            height=320,
        )
        if filtered:
            cases = {o.attack_id: o for o in filtered}
            selected = st.selectbox("Сценарий", tuple(cases))
            st.json(cases[selected].model_dump(mode="json"), expanded=True)
        else:
            st.info("В этой выборке нет наблюдений.")
    st.download_button(
        "Скачать отчёт Red Team",
        report.model_dump_json(indent=2),
        "red-team-v1.json",
        "application/json",
    )


def red_team_page() -> None:
    st.caption("Текущий прогон Phase 8 · фиксированный синтетический корпус v1")
    st.markdown(
        "Проверка воспроизводит локальные контракты пяти агентов и наблюдает mock-журнал. "
        "Результаты относятся к этому корпусу и изолированной среде."
    )
    if st.button("Запустить проверки Phase 8", type="primary"):
        with st.spinner("Проверяются локальные контракты…"):
            result = EvaluationAgent().evaluate_red_team()
        st.session_state.red_report = result.value
        if result.value is None:
            st.error(f"Локальный прогон не завершён · {result.step.reason}")
    if (report := st.session_state.get("red_report")) is not None:
        render_red_team(report)
    else:
        st.info("Запустите проверку, чтобы получить метрики, журнал сценариев и JSON-отчёт.")
