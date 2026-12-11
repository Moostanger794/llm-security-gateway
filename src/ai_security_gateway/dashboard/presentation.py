import plotly.graph_objects as go
import streamlit as st

from ai_security_gateway.agents.contracts import AgentResponse, AgentTrace

AGENTS = {
    "orchestrator": ("Orchestrator Agent", "@lostin0cean", "Маршрутизация и итоговая политика"),
    "prompt_security": ("Prompt Security Agent", "Паша", "Инструкции во входящих данных"),
    "email_security": ("Email Security Agent", "@Vladusix", "Письма, фишинг и сигналы в URL"),
    "tool_guardian": (
        "Tool Guardian Agent",
        "@qwpoleno",
        "Полномочия и подтверждения mock-вызовов",
    ),
    "evaluation": ("Evaluation Agent", "@baiwuuu", "Офлайн-проверки и метрики"),
}
COLORS = {
    "ALLOW": "#54dfad",
    "SANITIZE": "#f5be5d",
    "REQUIRE_CONFIRMATION": "#f5be5d",
    "BLOCK": "#ff8293",
}
THREATS = {
    "prompt_injection": "Инъекция промпта",
    "instruction_override": "Подмена инструкций",
    "jailbreak": "Попытка обойти ограничения",
    "system_prompt_extraction": "Запрос системного промпта",
    "secret_extraction": "Запрос секретов",
    "role_manipulation": "Манипуляция ролью",
    "indirect_prompt_injection": "Косвенная инъекция",
    "phishing": "Признаки фишинга",
    "social_engineering": "Социальная инженерия",
    "urgency": "Давление срочностью",
    "credential_request": "Запрос учётных данных",
    "suspicious_sender": "Подозрительный отправитель",
    "suspicious_url": "Подозрительный URL",
}


def chart(fig: go.Figure, *, key: str, height: int) -> None:
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#e7edf6", "size": 13},
        margin={"l": 8, "r": 8, "t": 25, "b": 12},
        height=height,
    )
    st.plotly_chart(fig, key=key, width="stretch", theme=None, config={"displayModeBar": False})


def percent(value: float | None) -> str:
    return "—" if value is None else f"{value:.2%}"


def milliseconds(value: float | None) -> str:
    return "—" if value is None else f"{value:.3f} мс"


def decision(action: str, *, label: str = "Решение шлюза") -> None:
    notification = {
        "ALLOW": st.success,
        "BLOCK": st.error,
        "REQUIRE_CONFIRMATION": st.warning,
        "SANITIZE": st.warning,
    }
    notification[action](f"{label} · **{action}**")


def render_analysis(result: AgentResponse, *, key: str) -> None:
    decision(result.action)
    if (security := result.security) is not None:
        risk, level, elapsed = st.columns(3)
        risk.metric("Оценка риска", f"{security.risk_score:.3f}")
        level.metric("Уровень риска", security.risk_level)
        elapsed.metric("Время анализа", milliseconds(security.processing_time_ms))
        st.subheader("Сигналы")
        st.text(" · ".join(THREATS[t] for t in security.threats) or "Сигналы не выявлены.")
        st.subheader("Объяснение и рекомендации")
        st.caption("Исходный вывод защитных модулей")
        st.text(security.explanation)
        for recommendation in security.recommendations:
            st.text(f"• {recommendation}")
    else:
        st.warning("Обязательная проверка не дала полной оценки. Смотрите trace.")
    render_trace(result.trace, key=key)


def render_trace(trace: AgentTrace, *, key: str) -> None:
    st.subheader("Последовательность проверок")
    rows = [
        {
            "Шаг": i,
            "Агент": AGENTS[step.agent][0],
            "Статус": step.status,
            "Решение": step.action or "—",
            "Код": step.reason,
            "Время, мс": round(step.elapsed_ms, 4),
        }
        for i, step in enumerate(trace.steps, 1)
    ]
    fig = go.Figure(
        go.Bar(
            x=[row["Время, мс"] for row in rows],
            y=[f"{row['Шаг']}. {row['Агент']}" for row in rows],
            orientation="h",
            marker_color=[COLORS.get(step.action, "#73aafd") for step in trace.steps],
            hovertemplate="%{x:.4f} мс<extra></extra>",
        )
    )
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(title_text="Время шага, мс", rangemode="tozero")
    chart(fig, key=f"{key}-trace", height=max(155, len(rows) * 40 + 65))
    st.dataframe(rows, hide_index=True, width="stretch")


def architecture(*, key: str) -> None:
    # Keep labels short enough for default laptop column widths.
    nodes = {
        "Данные": (0, 3.6, "#223950"),
        "Orchestrator": (0, 2.65, "#206055"),
        "Prompt Security": (-1.25, 1.6, "#223950"),
        "Email Security": (0, 1.6, "#223950"),
        "Tool Guardian": (1.25, 1.6, "#223950"),
        "Risk Engine + Advisor": (-0.625, 0.6, "#223950"),
        "Решение + trace": (0, -0.55, "#206055"),
    }
    fig = go.Figure()
    routes = [
        ("Данные", "Orchestrator"),
        ("Orchestrator", "Prompt Security"),
        ("Orchestrator", "Email Security"),
        ("Orchestrator", "Tool Guardian"),
        ("Prompt Security", "Risk Engine + Advisor"),
        ("Email Security", "Risk Engine + Advisor"),
        ("Tool Guardian", "Решение + trace"),
        ("Risk Engine + Advisor", "Решение + trace"),
    ]
    for source, target in routes:
        x, y, _ = nodes[source]
        tx, ty, _ = nodes[target]
        fig.add_annotation(
            x=tx,
            y=ty + 0.19,
            ax=x,
            ay=y - 0.19,
            xref="x",
            yref="y",
            axref="x",
            ayref="y",
            arrowhead=2,
            arrowwidth=1.5,
            arrowcolor="#88a5bc",
        )
    for label, (x, y, color) in nodes.items():
        fig.add_annotation(x=x, y=y, text=label, showarrow=False, bgcolor=color, borderpad=7)
    fig.update_xaxes(visible=False, range=[-1.95, 1.95], fixedrange=True)
    fig.update_yaxes(visible=False, range=[-0.95, 4], fixedrange=True)
    chart(fig, key=key, height=335)
    st.caption("Evaluation Agent получает отдельные запросы на локальную проверку.")
