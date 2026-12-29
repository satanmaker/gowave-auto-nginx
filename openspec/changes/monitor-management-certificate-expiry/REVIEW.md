# Ревью локальных изменений — 2026-12-29 18:40:35

- **Цель:** локальные незакоммиченные изменения (worktree `.qwen/tmp/ds-zocgz_9f`, detached HEAD `53cbef4`).
- **Уровень:** medium (`--effort medium`, явно). Reverse audit не выполнялся — ограничение уровня, вердикт ограничен `Comment`.
- **Diff:** 6 неотслеживаемых файлов `openspec/changes/monitor-management-certificate-expiry/` (`.openspec.yaml`, `design.md`, `proposal.md`, `specs/lifecycle-management/spec.md`, `specs/panel-node-integration/spec.md`, `tasks.md`), +191 строка (191 source, 0 test/docs/generated), 1 чанк (прочитан полностью).
- **Инструменты и гейты:**
  - `qwen review build-test` — `toolchain: "unsupported"` (в репозитории нет npm-проекта; сборки/тесты не применимы);
  - `openspec validate --all --strict` — PASS (29 passed, 0 failed), включая `change/monitor-management-certificate-expiry`;
  - `python3 -m tools.source_syntax` (+ `--self-check`) — PASS;
  - `shellcheck --severity=error` — PASS (exit 0);
  - `tools.terminology_guard`, `tools.readme_audit`, `tools.ci_audit`, `tools.mock_audit` (393 проверки, 0 baseline), `tools.podman_e2e.harness_audit`, `tools.runtime_inventory`, `tools.verification_migration`, `tools.podman_e2e.catalog`, `tools.podman_e2e.trace --strict` (148 сценариев, 0 пробелов), `tools.podman_e2e.gate --check`, `tools.test_map check` — все PASS;
  - `script-lint` — «No executable scripts changed — nothing to lint»;
  - `test-efficacy` / `test-plan` — не применимы (изменений тестов нет, PR отсутствует).
- **Покрытие:** 1/1 чанк, 9 агентов, 9 сделали работу; `uncoverableChunks` и `unreviewedDimensions` — нет (кроме пропуска reverse audit как свойства medium).
- **Цепочка проверки:** верификатор подтвердил все 5 кандидатов (3 — высокая уверенность, 2 — низкая). Первый запуск верификатора упал по инфраструктурной ошибке (`unexpected EOF` провайдера); повторный запуск завершился успешно.

## Находки

Всего 5: 0 Critical, 5 Suggestion (3 high-confidence, 2 low-confidence). Low-confidence находки — только для ручного просмотра, в публикацию/инлайн не идут.

| ID | Severity | Conf. | Файл:строка | Кратко |
|---|---|---|---|---|
| R1-1 | Suggestion | high | `design.md:7` | Неверная ссылка: PR #45 (`a87b56f`) не подтверждает состояние `modules/verify_node_mtls.py` |
| R1-2 | Suggestion | high | `design.md:16` | Диагностика дублирует правило выбора `keygen` по `created_at` без проверки версии/схемы Панели |
| R1-3 | Suggestion | high | `tasks.md:1` | H1 артефактов расходятся с конвенцией `# Proposal` / `# Design` / `# Tasks` |
| R1-4 | Suggestion | low | `design.md:17` | План ограничивает проверку TLS временем, но не объёмом читаемого ответа |
| R1-5 | Suggestion | low | `design.md:23` | Нет параллельности/справедливого бюджета опроса между нодами — head-of-line blocking |

### Детали

**R1-1** (`openspec/changes/monitor-management-certificate-expiry/design.md:7`, Suggestion, high, [review])
- Issue: `design.md:7` утверждает «В PR #45 (`a87b56f`) `modules/verify_node_mtls.py` совпадает с текущим файлом», но ссылка не воспроизводится.
- Failure scenario: PR #45 — squash-коммит `72909d7` (файла с `MTLS_VERDICT` в нём нет), а `a87b56f` — docs-коммит на ветке `feature/upgrade-runtime-components-for-release`, не предок HEAD, меняет только `docs/LIVE_VPS_TESTING.md`, `docs/SERVER_ROUTING.md` и `openspec/changes/upgrade-runtime-components-for-release/tasks.md`; текущий файл побайтово совпадает с `40e8715`.
- Witness: `git`: `72909d7` (#45), `40e8715` (mtls), `a87b56f` (docs); `merge-base --is-ancestor a87b56f HEAD` → 1; diff `40e8715:modules/verify_node_mtls.py` vs HEAD → пусто.
- Suggested fix: сослаться на `40e8715` или «на дереве под ревью (HEAD)»; если подразумевался PR #45 — указать `72909d7`.

**R1-2** (`openspec/changes/monitor-management-certificate-expiry/design.md:16`, Suggestion, high, [review])
- Issue: диагностика сама выбирает активную запись `keygen` (самую раннюю по `created_at`) поверх приватной схемы Панели без рантайм-проверки версии/схемы.
- Failure scenario: при `GOWAVE_PANEL_VERSION=latest` (`openspec/specs/panel-node-integration/spec.md:492`) или обновлении Панели через `gowave-update.service` (`openspec/specs/lifecycle-management/spec.md:230`) изменение правила выбора `keygen` в новом выпуске приведёт к показу срока неиспользуемой записи как даты настройки Панели.
- Witness: цитаты `design.md:16`, `tasks.md:6`; grep по «верси|схем|latest|повтор» — рантайм-проверки нет; `spec.md:492`.
- Suggested fix: даты клиента брать из предъявленного в соединении; путь через БД привязать к версии/схеме (`PRAGMA table_info`) и возвращать «не определено» при несовпадении.
- Fix witness: сценарий в `tools/podman_e2e/mtls.py` на чужой схеме `keygen` → «не определено»; без гейта выводится дата самой ранней строки.
- Fix constraint: `openspec/specs/lifecycle-management/spec.md:230`, `openspec/specs/panel-node-integration/spec.md:492`.

**R1-3** (`openspec/changes/monitor-management-certificate-expiry/tasks.md:1`, Suggestion, high, [review])
- Issue: H1 трёх артефактов — русские описательные заголовки вместо `# Proposal` / `# Design` / `# Tasks`.
- Failure scenario: `grep -c '^# Tasks' openspec/changes/*/tasks.md` даёт 0 только для этого change'а; шаблонный разбор по типу артефакта не находит H1.
- Witness: активные — 9/10 с `# Proposal`/`# Design`/`# Tasks`; архив — 49/49 proposal, 47/47 design, 49/49 tasks; `openspec validate` проходит.
- Suggested fix: вернуть H1 к `# Proposal`, `# Design`, `# Tasks`; русский текст оставить в теле.

**R1-4** (`design.md:17`, Suggestion, low, [review])
- План ограничивает проверку TLS временем, но не объёмом читаемого ответа; `perform_mtls_handshake` (`modules/verify_node_mtls.py:138-143`) читает `recv(4096)` до EOF без предела.
- Witness: not run — диф только документационный; подтверждение по цитатам.

**R1-5** (`design.md:23`, Suggestion, low, [review])
- План не задаёт параллельности/распределения общего бюджета опроса между нодами; при последовательном опросе первая недоступная нода (таймаут по умолчанию 10 с, `modules/verify_node_mtls.py:164`) может съесть весь бюджет.
- Witness: not run — диф только документационный; подтверждение по цитатам.

## Вердикт

`Verdict: Comment`

Причины: находки уровня Suggestion без Critical; medium-проход не выполняет reverse audit (`unreviewed-dimension`), поэтому вердикт ограничен `Comment`.

## Cost ledger

```
Cost ledger: 195 model calls · 12.7M input (96% cached) · 237k output (179k thinking) · 16 min wall
  main loop: 27 calls · 4.1M in · 17k out
  agent runs: 11
    agent 3c: 46 calls · 3.2M in · 31k out
    agent verify (×2): 35 calls · 1.9M in · 51k out
    agent 3b: 25 calls · 1.5M in · 40k out
    agent 1c: 15 calls · 751k in · 26k out
    agent 1a: 12 calls · 462k in · 21k out
    agent 2: 11 calls · 336k in · 29k out
    agent 3a: 7 calls · 172k in · 4k out
    agent 4: 6 calls · 150k in · 12k out
    …and 2 more agents · 204k in combined
```
