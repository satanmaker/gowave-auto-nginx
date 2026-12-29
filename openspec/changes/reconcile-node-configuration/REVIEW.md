# Ревью локальных изменений — 2026-12-29 18:21:52

## Цель и провенанс

- Цель: локальные незакоммиченные изменения, рабочий каталог `.qwen/tmp/ds-joat8ieq` (detached HEAD `53cbef4`).
- Диапазон: `HEAD` рабочего дерева; все 6 файлов — неотслеживаемые новые файлы `openspec/changes/reconcile-node-configuration/` (в `git diff HEAD` их нет, `capture-local` добавил их через `/dev/null`).
- Уровень усилий: **medium** (сбалансированное ревью: верификация находок есть, обратный аудит не запускается).
- Платформа проверок: Linux, Bash-репозиторий без npm/Python-пакета (`qwen review build-test` → `toolchain: unsupported`).

### Гейты

- `script-lint`: выполнен — `ok: true`, «No executable scripts changed — nothing to lint» (`diffHash: 16da45a5…`).
- `build` / `test`: `qwen review build-test` неприменим (нет корневого манифеста сборки); Agent 7 выполнил детерминированные проверки CI из базовой ветви (ниже).
- `test-plan`: не применим (не PR).
- `test-efficacy`: не применим (нет тестового раннера).
- Обратный аудит (reverse audit): не запускался — сбалансированный tier medium его пропускает; вердикт ограничен Comment.

## Статистика диффа

- Файлов: 6 (все новые, только документация OpenSpec, 0 строк исполняемого кода).
- Строк добавлено: 234; удалено: 0.
- Покрытие: 2/2 чанка прочитаны, 9/9 агентов отработали (`check-coverage`: ok).

## Сборка и тесты (Agent 7)

`qwen review build-test` → `{"toolchain": "unsupported", "ok": true}` (нет `package.json`/`pyproject.toml`/`Makefile` и др.). Вместо него выполнены проверки CI из `.github/workflows/lint-and-nonroot.yml`:

| Команда | Результат |
|---|---|
| `openspec validate --all --strict` | 29 passed, 0 failed (включая `reconcile-node-configuration`) |
| `python3 -m tools.source_syntax` (+ `--self-check`) | PASS (188 файлов) |
| `python3 -m tools.terminology_guard --self-check` | PASS (0 нарушений) |
| `python3 -m tools.readme_audit --self-check` | PASS |
| `python3 -m tools.ci_audit --self-check` | PASS |
| `python3 -m tools.mock_audit` (+ `--self-check`) | PASS (393 проверки, 0 baseline) |
| `python3 -m tools.podman_e2e.harness_audit --self-check` | PASS |
| `python3 -m tools.runtime_inventory` (+ `--self-check`) | PASS (77 файлов) |
| `python3 -m tools.verification_migration check` + self-check | PASS |
| `python3 -m tools.podman_e2e.catalog check` | PASS |
| `python3 -m tools.podman_e2e.trace --strict` | 148 сценариев, 148 строк, 0 пробелов |
| `python3 -m tools.podman_e2e.gate --check` | 5 обязательных проверок согласованы |
| `python3 -m tools.test_map check` | PASS |
| `shellcheck --severity=error …` | EXIT=0 |

Podman/QEMU-приёмка и live-VPS не запускались (дифф не меняет исполняемого кода).

## Находки

Верификация: 9 находок заведено, 9 подтверждено (8 — высокая уверенность, 1 — низкая). Критических нет.

### High confidence

1. **[Suggestion]** `openspec/changes/reconcile-node-configuration/design.md:19` — `[review]`
   - **Что не так:** решение предписывает проверять аргументы (код 2) до захвата общей блокировки, что противоречит закреплённой проверке `MN-LOCK-CLI`, и ни одна задача не обновляет её и не сохраняет прежний порядок.
   - **Сценарий отказа:** `tools/podman_e2e/lock_cases.py:396-401` при удерживаемой блокировке запускает `gowave-auto.sh node reapply` без имени и требует фразу блокировки и отсутствие маркера `Usage: gowave-auto.sh node reapply` (`markers_absent`, `lock_cases.py:967-974`; запись `MN-LOCK-CLI` в `catalog.py:697`). Сегодня `reapply` берёт `require_root`/`acquire_lock` (`gowave-auto.sh:3454-3455`) раньше проверки имени (`:3458-3461`; контракт закреплён комментариями `:2643-2647`, `:3399-3405`). Реализация по design.md:19 напечатает Usage под чужой блокировкой и уронит `MN-LOCK-CLI`.
   - **Witness:** not run — дифф документационный; трассировка design.md:19, `gowave-auto.sh:2643-2647,3399-3405,3454-3461`, `lock_cases.py:396-401,967-974,1020-1036`, `catalog.py:697`.
   - **Предлагаемое исправление:** оговорить, что для `node reapply` проверка аргументов идёт после `acquire_lock`, либо добавить задачу обновить `lock_cases.py` и записи `MN-LOCK-CLI`, сохранив отказ по блокировке раньше иных эффектов.
   - **Fix witness:** `MN-LOCK-CLI` должен оставаться красным, если `node reapply` печатает `Usage:` под удержанной блокировкой.
   - **Fix constraint:** `markers_absent` требует отсутствия post-lock маркера под чужой блокировкой (`lock_cases.py:967-974`).

2. **[Suggestion]** `openspec/changes/reconcile-node-configuration/design.md:21` — `[review]`
   - **Что не так:** ни одна задача не проверяет сохранение параметров SSH (строгая проверка ключа, явный ключ/агент, порт) в фазе отката и отсутствие автоматического добавления ключа.
   - **Сценарий отказа:** задача 1.3 проверяет только сеанс чтения, 3.5 — итоговое восстановление; новая операция 3.2 добавляет собственный SSH-путь, и откат может ослабнуть (`StrictHostKeyChecking=no/accept-new`, запись в `known_hosts`, `ssh-keyscan`/`ssh-copy-id`) при зелёных 3.5. Наблюдателя за argv SSH в `tools/podman_e2e` нет (`GOWAVE_SSH_BIN` в `tools/`/`modules/` не используется).
   - **Witness:** not run — дифф документационный; трассировка design.md:21, tasks.md:9,22,25, `specs/panel-node-integration/spec.md:17-18`, пустой grep `GOWAVE_SSH_BIN` в `tools/`/`modules/`.
   - **Предлагаемое исправление:** в 1.3/3.5 записывать argv каждого ssh-вызова всех фаз (подмена `GOWAVE_SSH_BIN`); требование — `BatchMode=yes`, `StrictHostKeyChecking=yes`, `UserKnownHostsFile`, переданные порт и ключ/агент, без `ssh-copy-id`/`ssh-keyscan` и записи в `known_hosts`.
   - **Fix witness:** новый шаг в `MN-MIGRATE`/3.5 — при `-o StrictHostKeyChecking=no` в пути отката шаг должен падать.

3. **[Suggestion]** `openspec/changes/reconcile-node-configuration/design.md:25` — `[review]`
   - **Что не так:** у желаемой конфигурации для серверных объектов нет названного производителя: рендереры лежат внутри установщика, который решение 2 запрещает вызывать, а шаблоны уже существуют в разошедшихся копиях.
   - **Сценарий отказа:** stream-конфиг — heredoc `gowave-node-auto.sh:5370-5394` против `generate_stream_config` `modules/nginx.sh:242-317`; cover-сайт — `modules/nginx.sh:166-214` (переменные из `:13-17`, падает при отсутствии каталога) против payload-копии `gowave-node-auto.sh:5027-5064` (инлайн-умолчания, возвращает 0). Как только план начнёт сам вычислять ожидаемые байты, при операторском `GOWAVE_COVER_*` он разойдётся с установщиком и даст ложное отличие на здоровой ноде.
   - **Witness:** not run — дифф документационный; трассировка `modules/nginx.sh:166-214,242-317`, `gowave-node-auto.sh:5027-5064,5370-5394`, `gowave-auto.sh:3180-3210`.
   - **Предлагаемое исправление:** указать единственного производителя содержимого без побочных эффектов (рендер-вход на ноде или общий `modules/*.sh`) и использовать его из плана и установщика.
   - **Fix constraint:** решение 2 запрещает запуск установщика (`design.md:25`).

4. **[Suggestion]** `openspec/changes/reconcile-node-configuration/design.md:34` — `[probe]`
   - **Что не так:** требование «неизвестный статус старого таймера — ошибка» не называет производителя значения: `local_geodata_timer_optout_state` (`modules/node.sh:631-656`) схлопывает любой непрочитанный ответ `systemctl is-enabled` в `enabled`, а удалённая ветвь гасит код возврата (`gowave-auto.sh:2239-2240`).
   - **Сценарий отказа:** при `static`/`generated`/пустом ответе (сбой `systemctl`) продюсер печатает `enabled` с кодом 0; план передаёт `geodata_cron=None` и тихо возвращает расписание обновления баз, от которого оператор отказался; удалённая нога при той же ошибке даст пустой вывод — диагностика разойдётся. Тот же продюсер читает `node add` (`gowave-auto.sh:3236`).
   - **Witness:** probe — `local_geodata_timer_optout_state` на фикстуре: `static` → `enabled rc=0`, `generated` → `enabled rc=0`, `<empty>` → `enabled rc=0`, `disabled` → `optout rc=0`, `masked` → `optout rc=0`.
   - **Предлагаемое исправление:** в решении 2 указать владельцем троичного состояния продюсера (`unknown` + проброс кода в `remote_manage_timer state`), план блокируется на `unknown`; отразить в задачах 2.2 и 3.3.
   - **Fix constraint:** «Неизвестный статус старого таймера — ошибка» (`design.md:34`), «Неизвестный владелец… блокируют весь план» (`design.md:29`).

5. **[Suggestion]** `openspec/changes/reconcile-node-configuration/specs/lifecycle-management/spec.md:36` — `[review]`
   - **Что не так:** ни одна задача не проверяет код возврата команды при успешном откате (требование «Успешный откат не означает успех команды»).
   - **Сценарий отказа:** общий обработчик меню и CLI возвращает 0 после успешного отката; автономный вызов с `GOWAVE_MIGRATE_EXISTING=yes` получает успех при недоведённой операции, а задача 3.5 проверяет только состояние узла.
   - **Witness:** not run — дифф документационный; трассировка `specs/lifecycle-management/spec.md:28,36`, tasks.md:8,20,24, design.md решения 3–4.
   - **Предлагаемое исправление:** в 3.5 требовать ненулевой код возврата исходной команды и различие сообщения об откате и успехе; путь меню — в 2.4.
   - **Fix witness:** шаг 3.5 — мутация «вернуть 0 после успешного отката» должна валить случай.

6. **[Suggestion]** `openspec/changes/reconcile-node-configuration/specs/panel-node-integration/spec.md:6` — `[review]`
   - **Что не так:** требование «отказ даже при заранее данном согласии» не имеет проверки: задачи 1.2/1.3 требуют отказов, но не с `GOWAVE_MIGRATE_EXISTING=yes`.
   - **Сценарий отказа:** если реализация сохранит сегодняшнюю трактовку env как разрешения присваивать незарегистрированные файлы (`gowave-node-auto.sh:6487-6491` включает `GOWAVE_ADOPT_UNOWNED=1`, `:894-896` пропускает их), задачи 1.2/1.3 без env останутся зелёными, а в автоматизации чужая конфигурация будет принята под управление.
   - **Witness:** not run — дифф документационный; трассировка `specs/panel-node-integration/spec.md:6`, design.md:38, tasks.md:8,9,17, `gowave-node-auto.sh:894-896,5197-5199,6487-6491`.
   - **Предлагаемое исправление:** каждый отрицательный случай 1.2/1.3 запускать дважды — без env и с `GOWAVE_MIGRATE_EXISTING=yes` — с одинаковым отказом.
   - **Fix witness:** сценарии 1.2/1.3 — при трактовке env как разрешения присваивать файлы должны падать.

7. **[Suggestion]** `openspec/changes/reconcile-node-configuration/tasks.md:7` — `[review]`
   - **Что не так:** ни одна задача не требует, чтобы неполное наблюдение валило случай, хотя design.md (раздел 5) говорит «Неполное наблюдение не считать успехом».
   - **Сценарий отказа:** наблюдателя событий записи/переименования в `tools/podman_e2e` нет; если он стартует после команды, теряет события при переполнении очереди или обрывается с SSH-сессией, случай увидит «ноль записей» и пройдёт зелёным — вакуумное подтверждение сценария «Исправная нода».
   - **Witness:** not run — дифф документационный; трассировка design.md:52, tasks.md:7,16,26 и пустой grep `inotify|fanotify` по `tools/ modules/ gowave-auto.sh gowave-node-auto.sh`.
   - **Предлагаемое исправление:** в 1.1 и повтор 2.3 вписать условие отказа при непокрытом окне, переполнении очереди или отсутствии наблюдателя хотя бы на одной стороне; проверять наблюдатель заведомой записью.
   - **Fix witness:** новый наблюдатель в `multi_node.py` — мутации «запустить после команды» и «отключить запись» должны переводить случай в FAIL.

8. **[Suggestion]** `openspec/changes/reconcile-node-configuration/tasks.md:21` — `[review]`
   - **Что не так:** ни одна задача не проверяет отказ при изменении объекта со стороны веб-интерфейса Панели между расчётом плана (согласием) и PATCH.
   - **Сценарий отказа:** design.md (решение 3) требует перечитывать объект перед каждым PATCH и выходить при изменении плана; названный в 3.1 «конкурирующий запуск» отсекается `acquire_lock` (`gowave-auto.sh:3455`) до повторного чтения, а «смена цели» в 2.4 — про выбор ноды. Мутация «убрать повторное чтение перед PATCH» пройдёт все задачи 1.1–3.6, а правка оператора в Панели будет молча перезаписана.
   - **Witness:** not run — дифф документационный; трассировка design.md:40, `specs/lifecycle-management/spec.md:26`, tasks.md:17,21, `gowave-auto.sh:3455`.
   - **Предлагаемое исправление:** сценарий в 3.1/3.3 — после плана с `GOWAVE_MIGRATE_EXISTING=yes` изменить запись/профиль ноды в Панели по API; требование — ненулевой код, отсутствие PATCH поверх изменённого объекта, напечатанное отличие, никаких записей на ноде.
   - **Fix witness:** новый шаг в `MN-MIGRATE` — при удалении повторного чтения перед PATCH должен падать.

### Needs Human Review (низкая уверенность, терминал-only)

9. **Possibly: [Suggestion]** `openspec/changes/reconcile-node-configuration/tasks.md:15` — `[review]`
   - **Что не так:** задача 2.2 переписывает общую функцию `converge_node_standard_profile`, у которой есть второй вызывающий — `node add` (`gowave-auto.sh:3236`), — а Non-Goals выводят `node add` из объёма, и ни одна задача не перепроверяет его путь.
   - **Сценарий отказа:** после разделения вызов `add` попадает в новый шаг плана; запись владения создаётся `record_node_mutation_targets` (`gowave-node-auto.sh:6616`), поэтому ветвь «недостаточно доказательств» не очевидна, но исполнитель может добавить особый случай для `add` либо поведение `add` изменится без запланированной проверки — топология Podman и `MN-MIGRATE` покрывают только reapply (верификатор понизил до low).
   - **Witness:** not run — дифф документационный; трассировка tasks.md:15, design.md:13, `gowave-auto.sh:3236,3548,3621`, `gowave-node-auto.sh:902-960,6616`.
   - **Предлагаемое исправление:** зафиксировать инвариант для вызывающего `add` и добавить повторный прогон `node add` в шаг топологии решения 5 / задачу 3.5.

## Not reviewed

- **Глубина, оборванная бюджетом (ностроение агентов, не блокирует):** `agent 2` (Security) — проверка соответствия требований design.md/spec.md фактическому коду (`modules/recovery.sh`, `modules/recovery.py`, `gowave-node-auto.sh`) не выполнялась: вне осей безопасности (соответствие коду проверено агентами 1a/3b/3c); `agent 3a` — сообщил «нет — все проверки выполнены в пределах бюджета».
- **Обратный аудит** не запускался — tier medium; явный кэп вердикта.
- **Podman/QEMU-приёмка и live-VPS** не запускались (дифф не меняет исполняемого кода).

## Вердикт

Verdict: Comment

## Cost ledger

```
Cost ledger: 192 model calls · 14.0M input (96% cached) · 254k output (178k thinking) · 16 min wall
  main loop: 22 calls · 3.3M in · 26k out
  agent runs: 11
    agent verify (×2): 44 calls · 3.1M in · 43k out
    agent 3c: 25 calls · 2.3M in · 45k out
    agent 1c: 26 calls · 2.2M in · 37k out
    agent 3b: 22 calls · 1.0M in · 32k out
    agent 1a: 16 calls · 999k in · 31k out
    agent 5: 14 calls · 541k in · 24k out
    agent 3a: 8 calls · 242k in · 6k out
    agent 7: 10 calls · 216k in · 6k out
    …and 2 more agents · 88k in combined
```

Полный JSON: `.qwen/reviews/2026-12-29-182152-local-cost-ledger.json`.
