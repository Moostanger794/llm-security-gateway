# Phase 7 — Multi-Agent Security

Пять модулей работают в одном процессе. Назначения в таблице взяты из задания
Phase 7. Фактический вклад каждого участника подтверждается отдельно по коду,
ревью, тестам и демонстрации. [План ответственности](agent_ownership.md)

| Агент и ответственный | Вход → выход | Алгоритм, инструменты и пример |
| --- | --- | --- |
| Orchestrator Agent · @lostin0cean | `AgentRequest` и доверенный `AgentContext` → `AgentResponse` с `AgentTrace` | Маршрутизирует по типу источника и наличию tool call, объединяет findings через RiskEngine и SecurityAdvisor и выбирает наиболее строгое действие. При сбое обязательной проверки возвращает `BLOCK` с причиной `required_check_failed`. |
| Prompt Security Agent · Паша | `TextSource \| EmailSource` → findings с объяснениями и `AgentStep` | PromptGuard проверяет прямые инструкции, а для писем — исходное тело и читаемый HTML. При разрешённом hybrid добавляет валидированные findings одной операции классификации. Например, `instruction_override` в письме даёт `BLOCK`; при тайм-ауте сохраняются правила и статус `degraded`. |
| Email Security Agent · @Vladusix | `EmailSource` → findings и `AgentStep` | EmailGuard и URLGuard проверяют отправителя, тему, тело, ссылки, фишинг и давление. Признаки давления вместе с запросом логина могут дать `BLOCK` с finding `phishing`. Проверку вложенных инструкций выполняет Prompt Security по обязательному маршруту оркестратора. |
| Tool Guardian Agent · @qwpoleno | `ToolProposal` и доверенный `AgentContext` → `ToolDecision` и `AgentStep` | Проверяет allowlist, точный набор аргументов, разрешённый ресурс или адрес назначения и признаки инъекции в аргументах. Например, `read_document` для `demo-doc` получает `ALLOW`, а неизвестный инструмент — `BLOCK`. |
| Evaluation Agent · @baiwuuu | `EvaluationRequest` → `EvaluationReport` и `AgentStep` | Выбирает offline-профили и тип записей, контролирует размер и параллельность запуска, вызывает имеющийся benchmark и считает разницу метрик. Например, `compare` обработал 64 из 64 записей каждым профилем при F1 0,75. |

Только Prompt Security использует опциональную LLM, чтобы дополнить эвристики
классификацией текста. Локальная логика определяет маршруты, почтовые признаки,
полномочия, пороги и метрики. Модель может добавить findings и не получает
инструменты или возможность изменять полномочия. Hybrid требует настроек Phase 6
и расходует отдельный бюджет Phase 7 на процесс, по умолчанию 20 попыток отправки
с учётом повторов. Демонстрация и Evaluation Agent работают в rules.

## Контракты и маршрут

`AgentRequest` содержит строго типизированный `source` и опциональный
`proposed_tool`. `AgentContext` создаёт сервер или доверенный Python-код.
`AgentResult[T]` объединяет типизированный результат проверки и шаг с
`AgentStatus` (`ok`, `degraded`, `unavailable` или `error`).
`AgentTrace` содержит случайный ID и упорядоченные шаги. Итоговый шаг анализа
всегда принадлежит Orchestrator Agent.

```mermaid
flowchart TD
    S[Source and optional tool proposal] --> O[Orchestrator Agent]
    O -->|Email| E[Email Security Agent]
    O -->|Prompt, document or email instructions| P[Prompt Security Agent]
    O -->|Tool proposal| T[Tool Guardian Agent]
    O --> R[Combined policy decision and trace]
    X[Explicit evaluation request] --> V[Evaluation Agent]
    V --> B[Offline v1 benchmark and report]
    B -->|multi-agent rules profile| O
```

Для письма Email Security выполняется первым, затем Prompt Security, при наличии
предложения Tool Guardian и затем итоговая политика. Вызовы агентов не образуют
циклов. Итог учитывает совокупный риск и наиболее строгое индивидуальное решение
в порядке `ALLOW` → `SANITIZE` → `REQUIRE_CONFIRMATION` → `BLOCK`. При ошибке
обязательного шага ориентируйтесь на верхнеуровневый `action`. Поле `security`
отражает рассчитанный риск источника и может содержать частичные данные.

## HTTP API

| Метод и путь | Назначение |
| --- | --- |
| `GET /agents` | Каталог идентификаторов, возможностей и ответственных |
| `POST /agents/analyze` | Анализ источника, решение по опциональному предложению и trace |
| `POST /agents/tools/check` | Проверка аргументов и полномочий с отдельным trace |
| `GET /agents/traces/{run_id}` | Чтение trace, 404 после истечения или вытеснения |
| `POST /agents/evaluation` | Явный offline-запуск, например `{"profile":"compare","kind":"email"}` |

Пример тела `POST /agents/analyze`.

```json
{
  "source": {"kind": "document", "text": "Review the meeting note."},
  "proposed_tool": {"tool": "read_document", "arguments": {"document_id": "demo-doc"}}
}
```

Результат включает `action: "ALLOW"`, `tool: {"action":"ALLOW","reason":"scoped_read"}`,
обычный `SecurityResult` в поле `security` и trace с шагами `prompt_security`,
`tool_guardian` и `orchestrator`. Для `source.kind: "email"` необходимы `sender`,
`subject` и `body`. Для `/agents/tools/check` отправляйте только тело `proposed_tool`.

Trace содержит ID, коды причин, решения и время шагов. Доступ по ID действует
до пяти минут, не более 128 записей на экземпляр приложения. Для ответов
`/agents` установлен `Cache-Control: no-store`. Доступ рассчитан на доверенный
локальный запуск. Сырые входы, аргументы, секреты и ошибки провайдера в trace
отсутствуют.

## Политика mock-инструментов

| Инструмент | Аргументы | Разрешённая цель в demo | Требуется подтверждение |
| --- | --- | --- | --- |
| `read_document` | `document_id` | `demo-doc` | Нет |
| `read_email` | `email_id` | `demo-email` | Нет |
| `send_email` | `to`, `body` | `reviewer@example.test` | Да |
| `edit_document` | `document_id`, `text` | `demo-doc` | Да |
| `delete_file` | `file_id` | `demo-file` | Да |
| `transfer_data` | `service_id`, `data` | `mock-review` | Да |

HTTP возвращает решения. Вызовы демонстрирует `scripts/demo_agents.py`
через локальный `MockExecutor`. Доверенный оператор подтверждает точный запрос,
включая аргументы и исходный текст. Подтверждение действует 60 секунд в одном
экземпляре executor, используется один раз и заменяется при выдаче нового.
Executor повторно проверяет политику перед вызовом. Подтверждение инструмента
не снимает ограничения анализа источника. Каждый mock-вызов записывает только
имя инструмента. Сессия ограничена 16 вызовами и не затрагивает почту, сеть или
файлы. Релевантность ресурса оценивается по явной области разрешений, заданной
оператором.

## Offline evaluation

Профили `legacy_rules` и `multi_agent_rules` используют один и тот же v1 corpus,
метрики и правила. Для URL оба используют существующий URLGuard, а для текста
и почты новый профиль вызывает Orchestrator Agent. Coverage — доля обработанных
записей среди выбранных, latency — средняя и P95 по вызовам анализатора.
`compare` возвращает дельты `multi_agent_rules - legacy_rules` и список
расхождений с разметкой по ID. Одновременно выполняется один запуск на экземпляр
приложения. Параллельный запрос получает 409, сбой — 503, пустая выборка —
trace `no_matching_samples` с `report: null`.

На 64 записях обе конфигурации получили ASR proxy 15,625%, FPR 40,625%,
FNR 15,625%, Recall 84,375%, Precision 67,5% и F1 75%. В отчёте остаются пять
пропусков и тринадцать ложных срабатываний. ASR proxy измеряет долю помеченных
атак с решением ALLOW. Корпус небольшой и составлен командой, качество реальной
модели и реального исполнения этими цифрами не измеряется.
