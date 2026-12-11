# Команда и личный вклад

**le royal monceau gatsby seance**

Назначения зафиксированы в [Phase 7](../multi_agent.md) и в каталоге
`GET /agents`. Их соответствие Dashboard проверяет
[интеграционный тест](../../tests/integration/test_dashboard.py).
[Черновое распределение КП2](../agent_ownership.md) сохранено как история.
Для защиты используем ровно те идентификаторы участников, которые указаны
в действующих контрактах.

| Участник | Закреплённый агент | Что показать лично | Где проверять поведение |
| --- | --- | --- | --- |
| @lostin0cean | Orchestrator Agent | Порядок проверок письма, отказ обязательного шага, общий запрет | [Маршрутизация и обработка отказов](../../tests/integration/test_phase7_agents.py) |
| Паша | Prompt Security Agent | Сценарии 1 и 2, вес признаков, известный пропуск | [Нормализация и контекст](../../tests/unit/test_prompt_guard.py) |
| @Vladusix | Email Security Agent | Сценарии 3 и 4, разделение почтовых сигналов и команд | [Письма](../../tests/unit/test_email_guard.py) и [URL](../../tests/unit/test_url_guard.py) |
| @qwpoleno | Tool Guardian Agent | Сценарии 5–7, область прав, подтверждение и журнал | [Политика](../../tests/unit/test_phase7_agents.py) и [исполнение](../../tests/integration/test_phase7_agents.py) |
| @baiwuuu | Evaluation Agent | Запуск сравнения, матрица ошибок и два знаменателя ASR | [Оценка](../../tests/integration/test_evaluation.py) и [Phase 8](../../tests/integration/test_red_team.py) |

## Как подтвердить разработку

Для каждого участника требуется собственная реализация агентной логики,
её тесты, интеграция и показ. Подготовка слайдов или проверка чужого модуля
сами по себе этого не подтверждают. Перед индивидуальной оценкой участник
показывает свою часть изменения в коммите или PR, связанный тест, результат
ревью и воспроизводимый пример из [описания агентов](agents.md).

Общие материалы интеграции доступны в [PR #7](https://github.com/Moostanger794/llm-security-gateway/pull/7),
[PR #8](https://github.com/Moostanger794/llm-security-gateway/pull/8) и
[PR #9](https://github.com/Moostanger794/llm-security-gateway/pull/9).
Из одних назначений и общих PR невозможно подтвердить авторство конкретного
участника. В этом документе индивидуальное авторство и прохождение личного
показа не засвидетельствованы.
