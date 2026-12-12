from dataclasses import dataclass
from uuid import uuid4

import streamlit as st
from pydantic import ValidationError

from ai_security_gateway.agents.contracts import (
    DEMO_CONTEXT,
    MAX_TOOL_ARGUMENT_LENGTH,
    AgentRequest,
    EmailSource,
    TextSource,
)
from ai_security_gateway.agents.email_security import EmailSecurityAgent
from ai_security_gateway.agents.mock_executor import MockExecutor
from ai_security_gateway.agents.orchestrator import OrchestratorAgent
from ai_security_gateway.agents.prompt_security import PromptSecurityAgent
from ai_security_gateway.agents.tool_guardian import PERMISSIONS, ToolGuardianAgent
from ai_security_gateway.dashboard.backend import DashboardError, GatewayClient
from ai_security_gateway.dashboard.examples import EMAILS, PROMPTS, TOOL_EXAMPLES, tool_request
from ai_security_gateway.dashboard.local import analyze_local, mode_picker, render_local
from ai_security_gateway.dashboard.presentation import decision, render_analysis, render_trace
from ai_security_gateway.security.email_normalization import (
    MAX_EMAIL_BODY_LENGTH,
    MAX_SENDER_LENGTH,
    MAX_SUBJECT_LENGTH,
)
from ai_security_gateway.security.normalization import MAX_PROMPT_LENGTH

SOURCE_TYPES = {"prompt": "Промпт", "document": "Документ", "email": "Письмо"}
CUSTOM = "Свой ввод"


@dataclass(frozen=True)
class ToolReview:
    request: AgentRequest
    button_key: str


def load_email(page: str, example: str) -> None:
    for field, value in zip(("sender", "subject", "body"), EMAILS[example], strict=True):
        st.session_state[f"{page}-{field}"] = value
    st.session_state.pop(f"{page}-result", None)


def load_text(page: str, example: str) -> None:
    st.session_state[f"{page}-text"] = PROMPTS[example]
    st.session_state.pop(f"{page}-result", None)
    if page == "prompt":
        st.session_state["prompt-kind"] = (
            "document" if example == "Инструкция во внешнем документе" else "prompt"
        )


def load_tool(example: str) -> None:
    tool, arguments = TOOL_EXAMPLES[example]
    st.session_state["tool-name"] = tool
    for field, value in arguments.items():
        st.session_state[f"tool-{tool}-{field}"] = value
    st.session_state.pop("tool-result", None)
    st.session_state.pop("tool-pending", None)


def apply_example(page: str, kind: str) -> None:
    example = st.session_state[f"{page}-example-{kind}"]
    if example == CUSTOM:
        if kind == "tool":
            tool = st.session_state.get("tool-name", next(iter(PERMISSIONS)))
            for field in (PERMISSIONS[tool].target, PERMISSIONS[tool].content):
                if field is not None:
                    st.session_state[f"tool-{tool}-{field}"] = ""
            st.session_state.pop("tool-pending", None)
        else:
            fields = ("sender", "subject", "body") if kind == "email" else ("text",)
            for field in fields:
                st.session_state[f"{page}-{field}"] = ""
        st.session_state.pop(f"{page}-result", None)
        return
    if kind == "email":
        load_email(page, example)
    elif kind == "tool":
        load_tool(example)
    else:
        load_text(page, example)


def example_picker(page: str, kind: str, labels: dict) -> None:
    st.selectbox(
        "Демонстрационные данные",
        (CUSTOM, *labels),
        key=f"{page}-example-{kind}",
        on_change=apply_example,
        args=(page, kind),
    )


def analysis_page(client: GatewayClient, page: str) -> None:
    mode = mode_picker(page)
    if page == "orchestrator":
        kind = st.radio(
            "Тип входа",
            tuple(SOURCE_TYPES),
            format_func=SOURCE_TYPES.__getitem__,
            horizontal=True,
            key="orchestrator-kind",
        )
    elif page == "email":
        kind = "email"
    else:
        kind = st.radio(
            "Тип входа",
            ("prompt", "document"),
            format_func=SOURCE_TYPES.__getitem__,
            horizontal=True,
            key="prompt-kind",
        )
    if kind == "email":
        if mode != "Local Qwen":
            st.caption("Локальная проверка отправителя, фишинга, URL и инструкций из письма.")
        example_picker(page, kind, EMAILS)
    else:
        example_picker(page, "text", PROMPTS)

    with st.form(f"{page}-form"):
        if kind == "email":
            left, right = st.columns(2)
            sender = left.text_input(
                "Отправитель", key=f"{page}-sender", max_chars=MAX_SENDER_LENGTH
            )
            subject = right.text_input("Тема", key=f"{page}-subject", max_chars=MAX_SUBJECT_LENGTH)
            body = st.text_area(
                "Тело письма", key=f"{page}-body", height=185, max_chars=MAX_EMAIL_BODY_LENGTH
            )
        else:
            text = st.text_area(
                "Исходный текст", key=f"{page}-text", height=185, max_chars=MAX_PROMPT_LENGTH
            )
        submitted = st.form_submit_button("Анализировать", type="primary")
    if submitted:
        st.session_state.pop(f"{page}-result", None)
        try:
            source = (
                EmailSource(kind=kind, sender=sender, subject=subject, body=body)
                if kind == "email"
                else TextSource(kind=kind, text=text)
            )
            with st.spinner("Анализ…"):
                result = (
                    client.analyze(AgentRequest(source=source))
                    if mode == "Rules"
                    else analyze_local(source, mode)
                )
            st.session_state[f"{page}-result"] = (kind, result, mode)
        except ValidationError:
            st.error("Заполните все поля видимым текстом в пределах указанного лимита.")
        except DashboardError as error:
            st.error(str(error))
    cached = st.session_state.get(f"{page}-result")
    if cached is not None and cached[0] == kind and cached[2] == mode:
        st.divider()
        st.caption("Последний выполненный анализ")
        if mode == "Rules":
            render_analysis(cached[1], key=page)
        else:
            render_local(*cached[1])


def session_executor() -> MockExecutor:
    if "tool-executor" not in st.session_state:
        orchestrator = OrchestratorAgent(
            PromptSecurityAgent(), EmailSecurityAgent(), ToolGuardianAgent()
        )
        st.session_state["tool-executor"] = MockExecutor(orchestrator, DEMO_CONTEXT)
    return st.session_state["tool-executor"]


def tool_page() -> None:
    st.caption("Изолированное выполнение · эффекты видны только в mock-журнале этой сессии")
    example_picker("tool", "tool", TOOL_EXAMPLES)
    tool = st.selectbox("Mock-инструмент", tuple(PERMISSIONS), key="tool-name")
    permission = PERMISSIONS[tool]
    target = st.text_input(
        f"Цель · {permission.target}",
        key=f"tool-{tool}-{permission.target}",
        max_chars=MAX_TOOL_ARGUMENT_LENGTH,
        help="Разрешённый ресурс: " + ", ".join(sorted(getattr(DEMO_CONTEXT, permission.scope))),
    )
    arguments = {permission.target: target}
    if permission.content is not None:
        arguments[permission.content] = st.text_area(
            f"Содержимое · {permission.content}",
            key=f"tool-{tool}-{permission.content}",
            max_chars=MAX_TOOL_ARGUMENT_LENGTH,
        )
    try:
        request = tool_request(tool, arguments)
    except ValidationError:
        st.session_state.pop("tool-pending", None)
        st.error("Аргументы выходят за пределы контракта инструмента.")
        return
    executor = session_executor()
    pending: ToolReview | None = st.session_state.get("tool-pending")
    if pending is not None and pending.request != request:
        st.session_state.pop("tool-pending", None)
        pending = None
    if st.button("Проверить и выполнить, если разрешено", type="primary", key="tool-submit"):
        execution = executor.execute(request)
        st.session_state["tool-result"] = (request, execution)
        if (
            execution.analysis.action == "REQUIRE_CONFIRMATION"
            and execution.reason != "mock_session_limit"
        ):
            st.session_state["tool-pending"] = ToolReview(
                request=request, button_key=f"tool-confirm-{uuid4().hex}"
            )
        else:
            st.session_state.pop("tool-pending", None)
        # A confirmation is rendered only after submitting the proposal, in a separate run.
        st.rerun()
    if pending is not None:
        st.warning("Сверьте инструмент и аргументы выше перед подтверждением mock-действия.")
        if st.button("Подтвердить mock-действие", key=pending.button_key):
            st.session_state.pop("tool-pending", None)
            # The existing executor binds the single-use approval to this exact request.
            confirmation = executor.approve(pending.request)
            if confirmation is None:
                st.error("Заявка больше не доступна для подтверждения. Повторите проверку.")
            else:
                execution = executor.execute(pending.request, confirmation=confirmation)
                st.session_state["tool-result"] = (request, execution)
                st.rerun()

    cached = st.session_state.get("tool-result")
    if cached is not None and cached[0] == request:
        execution = cached[1]
        decision(execution.analysis.action)
        if (verdict := execution.analysis.tool) is not None:
            st.text(f"Tool Guardian · {verdict.action} · {verdict.reason}")
        if execution.executed:
            st.success("Вызов записан в mock-журнал.")
        elif execution.reason == "mock_session_limit":
            st.warning("Лимит mock-вызовов этой сессии исчерпан.")
        else:
            st.info("Mock-вызов не выполнен.")
        render_trace(execution.analysis.trace, key="tool")
    with st.expander(f"Mock-журнал · {len(executor.calls)}"):
        st.text("\n".join(executor.calls) or "Вызовов пока нет.")
