import streamlit as st

from ai_security_gateway import __version__
from ai_security_gateway.dashboard.backend import DashboardError, GatewayClient
from ai_security_gateway.dashboard.examples import EMAILS, PROMPTS, TOOL_EXAMPLES
from ai_security_gateway.dashboard.local import local_archive, phase12_archive
from ai_security_gateway.dashboard.operations import (
    analysis_page,
    load_email,
    load_text,
    load_tool,
    tool_page,
)
from ai_security_gateway.dashboard.presentation import AGENTS, architecture, percent
from ai_security_gateway.dashboard.reports import (
    archived_metrics,
    evaluation_page,
    red_team_page,
    summary_metrics,
)

TEAM = "le royal monceau gatsby seance"
PAGES = {
    "overview": "Обзор",
    "orchestrator": "Оркестратор",
    "prompt": "Защита промптов",
    "email": "Защита почты",
    "tool": "Контроль инструментов",
    "evaluation": "Оценка качества",
    "red_team": "Red Team Lab",
    "team": "Команда и архитектура",
}
DEMO = (
    *((label, "prompt", "text") for label in tuple(PROMPTS)[:2]),
    *((label, "email", "email") for label in tuple(EMAILS)[1:]),
    *((label, "tool", "tool") for label in TOOL_EXAMPLES),
    ("Результаты Phase 8", "red_team", ""),
)


def prepare_demo() -> None:
    label, page, kind = DEMO[st.session_state["demo-step"]]
    st.session_state["dashboard-page"] = page
    if kind:
        st.session_state[f"{page}-example-{kind}"] = label
        {"email": load_email, "text": load_text, "tool": lambda _, label: load_tool(label)}[kind](
            page, label
        )


def sidebar() -> str:
    with st.sidebar:
        st.caption("AI SECURITY GATEWAY")
        st.subheader("Панель защиты")
        st.badge("Локальный анализ", color="green")
        page = st.radio(
            "Раздел",
            tuple(PAGES),
            format_func=PAGES.__getitem__,
            key="dashboard-page",
            label_visibility="collapsed",
        )
        st.divider()
        with st.expander("Демонстрация для защиты"):
            st.selectbox(
                "Сценарий",
                tuple(range(len(DEMO))),
                key="demo-step",
                format_func=lambda i: f"{i + 1}. {DEMO[i][0]}",
            )
            st.button("Подготовить сценарий", on_click=prepare_demo)
            st.caption("После загрузки примера запустите проверку в открывшемся разделе.")
        st.caption(TEAM)
    return page


def overview(client: GatewayClient) -> None:
    st.markdown(
        "Шлюз анализирует промпты, документы и письма до передачи агенту. "
        "Оператор получает оценку риска, решение политики и последовательность проверок."
    )
    health_col, mode_col, agents_col = st.columns(3)
    try:
        health = client.health()
        health_col.metric("FastAPI", "Доступен", help=f"Версия {health.version}")
    except DashboardError:
        health_col.metric(
            "FastAPI", "Недоступен", help="Ожидается локальный API на 127.0.0.1:8000."
        )
    mode_col.metric("Режим анализа", "RULES")
    agents_col.metric("Агентные модули", len(AGENTS))
    st.divider()
    diagram, evidence = st.columns([1.55, 1], gap="medium")
    with diagram:
        with st.container(border=True):
            st.subheader("Маршрут анализа")
            architecture(key="overview-architecture")
    with evidence:
        with st.container(border=True):
            st.subheader("Offline benchmark")
            if (report := st.session_state.get("evaluation_report")) is not None:
                st.caption("Текущий результат из раздела «Оценка качества»")
                for profile, result in report.profiles.items():
                    st.metric(f"F1 · {profile}", percent(result.metrics.f1))
                    st.text(
                        f"Примеры: {result.metrics.samples} · "
                        f"ASR proxy: {percent(result.metrics.attack_success_rate_proxy)}"
                    )
            elif (archive := archived_metrics("legacy")) is not None:
                st.caption("Архив КП2 · 10.11.2026 · Phase 5, смешанный корпус v1")
                summary_metrics(archive, compact=True)
            else:
                st.info("Архив benchmark недоступен.")
            if (red := st.session_state.get("red_report")) is not None:
                st.divider()
                st.metric("Phase 8 · контракты", f"{red.overall.passed} / {red.overall.cases}")
                st.caption("Текущий прогон синтетического корпуса · Red Team Lab")
    st.subheader("Пять агентов")
    for group in (tuple(AGENTS.values())[:3], tuple(AGENTS.values())[3:]):
        columns = st.columns(len(group))
        for column, (name, owner, responsibility) in zip(columns, group, strict=True):
            with column.container(border=True):
                st.markdown(f"**{name}**")
                st.caption(owner)
                st.text(responsibility)


def team_page() -> None:
    st.caption(TEAM)
    st.subheader("Ответственные за модули")
    st.dataframe(
        [
            {"Агент": name, "Участник": owner, "Зона ответственности": description}
            for name, owner, description in AGENTS.values()
        ],
        hide_index=True,
    )
    st.caption("Назначения из документации Phase 7. Фактический вклад подтверждается отдельно.")
    st.subheader("Архитектура")
    architecture(key="team-architecture")
    st.markdown(
        "- Orchestrator маршрутизирует проверки по источнику и объединяет решения.\n"
        "- Prompt Security проверяет инструкции. При обработке письма Email Security "
        "дополняет результат анализом почтовых признаков и URL.\n"
        "- Tool Guardian проверяет область разрешений; исполнитель повторяет проверку "
        "при каждом mock-вызове.\n"
        "- Evaluation Agent запускает локальные измерения по фиксированным корпусам."
    )
    st.subheader("Границы проекта")
    st.markdown(
        "Локальные эвристики преимущественно англоязычные. Оценка риска отражает "
        "силу сигналов. Малые размеченные корпуса характеризуют только условия экспериментов. "
        "Mock-действия оставляют запись в памяти сессии."
    )
    st.link_button(
        "Открыть репозиторий на GitHub", "https://github.com/Moostanger794/llm-security-gateway"
    )


def main() -> None:
    st.set_page_config(
        page_title="AI Security Gateway",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    page = sidebar()
    if page != "tool":
        st.session_state.pop("tool-pending", None)
    st.caption(f"AI SECURITY GATEWAY  /  v{__version__}")
    st.title("Панель защиты" if page == "overview" else PAGES[page])
    client = GatewayClient()
    if page == "overview":
        overview(client)
    elif page in {"orchestrator", "prompt", "email"}:
        analysis_page(client, page)
    elif page == "tool":
        tool_page()
    elif page == "evaluation":
        evaluation_page(client)
        local_archive()
        phase12_archive()
    elif page == "red_team":
        red_team_page()
    else:
        team_page()


if __name__ == "__main__":
    main()
