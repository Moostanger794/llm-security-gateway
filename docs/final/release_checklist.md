# Чек-лист v1.0.0

## Историческая проверка Phase 10

- [x] База `main` синхронизирована, Phase 9 слита в `43873b4`.
- [x] Исходный запуск — 714 тестов, Ruff и pip check без ошибок.
- [x] Девять маршрутов OpenAPI сопоставлены с исходной версией.
- [x] Пакет, метаданные установки, `/health` и OpenAPI показывают 1.0.0.
- [x] Проверены обработка отказов, согласованность trace, лимиты запросов,
  изоляция mock-журналов, одноразовое подтверждение и отказ при изменении запроса.
- [x] Полный pytest в чистой копии — 746 прошли. Отдельно повторены API и Dashboard AppTest.
- [x] Проведены [техническое ревью](../final_review.md) и пересчёт по отдельным предсказаниям.
- [x] Ruff check, Ruff format --check и pip check прошли.
- [x] Запущены оба исходных smoke-скрипта, три демо и офлайн-оценка четырёх прогонов.
- [x] Проверены PowerShell, сборка Compose, порты loopback, UID и healthchecks,
  Dashboard → API, AppTest в контейнере и повторный запуск с `--pull never`.
- [x] Проверены исходные датасеты и сохранение двух локальных промптов КП2 вне Git.
- [x] Подготовлены [результаты](../final_evaluation.md), [изменения](../../CHANGELOG.md)
  и [заметки о версии](../release_notes_v1.0.0.md).

## Повторить на последнем коммите перед выпуском

- [ ] Сверить SHA в PR с одобренной ревизией. Проверить обе задачи
  [CI](https://github.com/Moostanger794/llm-security-gateway/actions/workflows/ci.yml)
  для push и pull request.
- [ ] Проверить `git diff --check origin/main...HEAD`, `git status --short`,
  состав образов и отсутствие локальных файлов, токенов, секретов и необработанных логов.
- [ ] На компьютере защиты открыть подготовленную сессию, проверить
  [сценарий](demonstration.md) и резерв через CLI. Автоматический AppTest
  не заменяет проверку проектора и ручной репетиции.
- [ ] Подтвердить личный вклад каждого участника по [свидетельствам разработки](team_responsibilities.md).
- [ ] При изменении кода повторить ревью, локальный прогон и CI.
  Проверить требования к одобрениям на момент слияния.
- [ ] Зафиксировать решение владельца о лицензировании. Сохранить атрибуцию BIPIA.
- [ ] Сверить итоговую ревизию main после слияния с проверенной веткой и дождаться CI.
- [ ] Отдельно согласовать тег и публикацию GitHub Release.

## Контрольные команды Windows

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m pytest -q -p no:cacheprovider
& $py -m pytest -q tests/integration/test_dashboard.py
& $py -m ruff check .
& $py -m ruff format --check .
& $py -m pip check
& $py scripts/smoke_prompt.py
& $py scripts/smoke_llm.py
& $py scripts/kp2_demo.py
& $py scripts/demo_agents.py
& $py scripts/demo_red_team.py
& $py scripts/final_evaluation.py
& $py scripts/phase12_stats.py
docker compose config --quiet
docker compose up --build --wait --wait-timeout 120
docker compose exec -T dashboard python scripts/smoke_compose.py
docker compose down
```

Выполняйте команды из корня после установки [зависимостей](../../README.md).
При ненулевом коде остановите проверку, запишите причину и завершите
запущенные службы. Флаг `--live` к командам этого релиза не добавляется.
