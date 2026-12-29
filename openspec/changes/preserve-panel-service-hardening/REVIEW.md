# Ревью локальных изменений — 2026-12-29 18:31:19

## Сводка

Проверено добавление OpenSpec-запроса `openspec/changes/preserve-panel-service-hardening/` (6 неотслеживаемых файлов: `.openspec.yaml`, `proposal.md`, `design.md`, `tasks.md`, две дельты `specs/backup-recovery/spec.md` и `specs/lifecycle-management/spec.md`; 194 строки, +194/−0, исполняемого кода нет). Уровень: **medium** (сбалансированный, без обратного аудита; вердикт ограничен `Comment`). Подтверждено 12 находок: 0 Critical, 9 Suggestion (5 высокой уверенности, 4 низкой) и 3 Nice to have; одна кандидатная находка отклонена верификатором (мнимое противоречие с базовым сценарием о равенстве действующих значений — базовый сценарий говорит о нормализованных effective-значениях, и дубль `/opt/gowave` его не нарушает).

## Происхождение (provenance)

- **Цель:** локальные незакоммиченные изменения (untracked) в рабочем дереве.
- **HEAD:** `53cbef4` (detached HEAD); база сравнения — этот HEAD, диффом захвачены неотслеживаемые файлы против `/dev/null`.
- **Платформа/инструменты:** Linux, проект на Bash/Python (не npm; `qwen review build-test` вернул `toolchain: unsupported`, применён fallback Agent 7).
- **Дифф:** 6 файлов, 194 строки (+194/−0), 1 чанк, `srcDiffLines: 194`, `testDiffLines: 0`, `docsDiffLines: 0`. Новые файлы OpenSpec классифицированы как source; исполняемых скриптов в диффе нет.
- **Гейты:**
  - `script-lint`: выполнен — чисто («No executable scripts changed — nothing to lint», `ok: true`).
  - `build` / `test` (Agent 7, детерминированные проверки CI из базовой ветки): выполнены — `openspec validate --all --strict` → 29 passed, 0 failed (включая change); `python3 -m tools.source_syntax` → PASS (188 файлов); `mock_audit` → PASS (393 проверки, 0 baseline); `shellcheck --severity=error` → exit 0; `runtime_inventory` → PASS (77); `catalog check`, `trace --strict` (148/148, 0 gaps), `test_map check`, `readme_audit`, `terminology_guard`, `ci_audit`, `harness_audit`, `verification_migration` → PASS. Контейнерная/podman-приёмка не запускалась: изменённых скриптов и сценариев в диффе нет.
  - `test-efficacy`: не применимо (тесты в диффе не менялись).
  - `test-plan`: не запускался (не PR-ревью).
  - `reverse audit`: пропущен — тир medium его не выполняет (это и ограничило вердикт до `Comment`).
- **Покрытие агентов:** 9 ролей (1a, 1c, 2, 3a, 3b, 3c, 4, 5, 7); роль 3c после обрыва доставки перезапущена отдельным workflow и доставила результат; `check-coverage` → 1/1 чанк, все агенты выполнили работу. Верификация: 2 шарда (`verify`), 14 кандидатов → 13 подтверждено, 1 отклонён.

## Находки

### Подтверждённые (высокая уверенность)

#### f1. Suggestion — `[probe]` — `openspec/changes/preserve-panel-service-hardening/design.md:7`

**Что не так:** `5124e01c` назван тегом, хотя это коммит, на который указывает тег `v1.5.1`.

**Сценарий отказа:** Исполнитель задачи 1.1 сверяет закреплённый выпуск по этой ссылке — запрашивает `releases/tag/5124e01c` или `git ls-remote --tags gowave-labs/gowave 5124e01c` — такого тега нет (возвращается только `refs/tags/v1.5.1^{}` = `5124e01c75214eb9f0cccd3049dfb52e3b8b3ebc`), и он либо решает, что ссылка ошибочна, либо закрепляет неверный идентификатор при проверке исходников.

**Свидетельство (witness):** `git ls-remote --tags https://github.com/gowave-labs/gowave | grep 5124e01c` → `5124e01c75214eb9f0cccd3049dfb52e3b8b3ebc\trefs/tags/v1.5.1^{}`; `git show a87b56f:openspec/changes/upgrade-runtime-components-for-release/design.md` → «стабильный выпуск **v1.5.1** (27.12.2026), тег указывает на `5124e01c`».

**Предлагаемое исправление:** «выпуск v1.5.1 (тег указывает на `5124e01c`) в `gowave-labs/gowave`».

**Fix witness:** N/A.

#### f4. Suggestion — `[review]` — `openspec/changes/preserve-panel-service-hardening/specs/backup-recovery/spec.md:5`

**Что не так:** Путь отката восстановления публикует БД с режимом `0640`, а требуемая проверка защиты ожидает `0600 gowave:gowave`.

**Сценарий отказа:** Восстановление допустимого архива Панели, не прошедшее `VERIFYING`, уходит в `rollback_restore`: `cp` снимка → `chmod 0640 "$DEFAULT_GOWAVE_DIR/gowave.db.rollback"` (`assets/backup/gowave-backup.sh:1367`) → `chown gowave:gowave` → `mv` → `systemctl start` → журнал `ROLLED_BACK`. Новое требование велит после отката подтвердить защиту по правилам `lifecycle-management`, где критерий — БД `0600 gowave:gowave`; проверка проваливается из-за собственного действия отката. На пути применения та же публикация делает `chmod 0600` (`assets/backup/gowave-backup.sh:1506`).

**Свидетельство:** Трассировка кода: `assets/backup/gowave-backup.sh:1367` (`chmod 0640` в `rollback_restore`) против `:1506` (`chmod 0600` на применении); прогон не выполнялся — диф состоит только из документов плана, ближайшая проверка — реальный `restore` в podman-стенде после реализации.

**Предлагаемое исправление:** Включить в design D4 и задачу 3.2 замену режима в `rollback_restore` на `0600` (или сохранение режима снимка) до запуска службы.

**Fix witness:** Успешный/откатный сценарий восстановления (cell `BACKUP_FAULT_CASE_ID` в `tools/podman_e2e/aio.py` либо ячейка задачи 3.2), расширенный проверкой `stat -c '%a %U:%G' /opt/gowave/gowave.db` = `600 gowave:gowave` после отката и журнала `ROLLED_BACK`; мутация: вернуть `chmod 0640` — ячейка краснеет.

**Fix constraint:** `openspec/specs/backup-recovery/spec.md:80` — «the live database is `0600 gowave:gowave` before Panel startup»; `openspec/specs/backup-recovery/spec.md:75` — «publishes the database with permissions `0600 gowave:gowave`».

#### f2. Suggestion — `[probe]` — паттерн, 2 места: `specs/backup-recovery/spec.md:20` и `specs/lifecycle-management/spec.md:43`

**Что не так:** Новые сценарии отката требуют `ROLLBACK_REQUIRED` при неудачной проверке после отката, но действующие требования той же спеки предписывают безусловный `ROLLED_BACK`.

**Сценарий отказа:** После слияния (`openspec archive` добавляет только новые требования, изменённых 0) постоянные спеки содержат одновременно безусловный `ROLLED_BACK` после отката (`openspec/specs/backup-recovery/spec.md:75` и `openspec/specs/lifecycle-management/spec.md:308`) и требование оставлять `ROLLBACK_REQUIRED`, если перезапущенная прежняя Панель не подтвердила доступность и защиту. Реализатор или автор приёмочного сценария получает два взаимоисключающих ожидания на одно состояние.

**Свидетельство:** `openspec archive preserve-panel-service-hardening -y` во временной копии: `+ 3 added, ~ 0, - 0`; в слитом файле `backup-recovery/spec.md` сохранена строка 75 «… marks journal `ROLLED_BACK`, and exits non-zero», в `lifecycle-management/spec.md` строка 308 «… marks the journal `ROLLED_BACK` … leaving the journal `ROLLBACK_REQUIRED` when the rollback itself cannot complete», рядом новые сценарии с требованием `ROLLBACK_REQUIRED`; текущий код подтверждает прежнее поведение (`modules/recovery.sh:430-439`, `assets/backup/gowave-backup.sh:1480`).

**Предлагаемое исправление:** Оформить изменения действующих сценариев как `## MODIFIED Requirements` (`Persistent Pre-Restore Recovery Snapshotting` в backup-recovery и `Channel switch failure and automatic rollback` в lifecycle-management): `ROLLED_BACK` только при подтверждённых данных, доступности и защите прежнего экземпляра, иначе `ROLLBACK_REQUIRED`; в `ADDED` оставить только действительно новое.

**Fix witness:** N/A.

#### f8. Suggestion — `[review]` — `openspec/changes/preserve-panel-service-hardening/specs/lifecycle-management/spec.md:5`

**Что не так:** Термин «совмещённый сервер» не соответствует каноническому глоссарию (`Panel server` / `All-in-One` / `Panel-only`).

**Сценарий отказа:** Спецификация и производные документы (`specs/lifecycle-management/spec.md:5`, `specs/backup-recovery/spec.md:5`, `proposal.md:9`) закрепляют неканонический синоним: поиск по `docs/GLOSSARY.md` («Сервер панели», «Всё на одном сервере», «Только панель») новые требования не находит, а `tools/terminology_guard` этот синоним не ловит, поэтому расхождение войдёт в постоянную спецификацию после слияния.

**Свидетельство:** `docs/GLOSSARY.md:15-17` — `Panel server`→«Сервер панели», `Panel-only`→«Только панель», `All-in-One (AIO)`→«Всё на одном сервере»; `openspec/specs/project-terminology/spec.md:20` требует именовать машины `Panel server`/`Node server`; `python3 -m tools.terminology_guard` → `TERMINOLOGY: PASS (0 violations)`; «совмещён» встречается только в этом change-каталоге.

**Предлагаемое исправление:** Заменить на «На сервере панели (режимы «Всё на одном сервере» и «Только панель»)…» в обоих файлах спецификаций и в `proposal.md`.

**Fix witness:** N/A.

**Fix constraint:** `openspec/specs/project-terminology/spec.md:20`: specifications SHALL name machines `Panel server` / `Node server` (`Сервер панели` / `Сервер ноды`); `docs/GLOSSARY.md` таблица «Компоненты, серверы и топологии».

#### f7. Suggestion — `[review]` — `openspec/changes/preserve-panel-service-hardening/tasks.md:18`

**Что не так:** Не назван механизм включения нового общего модуля в поставку: `packaging/runtime-files.txt` и `runtime_inventory --self-check`.

**Сценарий отказа:** Исполнитель добавляет новый модуль под `modules/` и подключает его в `panel.sh`, `recovery.sh` и `gowave-backup.sh`: in-tree приёмки зелёные. Без записи в `packaging/runtime-files.txt` проверка `python3 -m tools.runtime_inventory` в `.github/workflows/lint-and-nonroot.yml` краснеет (`runtime selection differs: missing=[...]`), а собранный release-архив модуль не содержит; `gowave-backup.sh` подключает модули условно (`[[ -f "$SCRIPT_DIR/modules/lock.sh" ]] && source ...`), поэтому проверка Панели при restore не выполняется или падает на отсутствующей функции, хотя задача 3.1 формально выполнена.

**Свидетельство:** `python3 -m tools.runtime_inventory` → `RUNTIME: PASS (77 allow-listed files)`; `--self-check` → `missing module: expected=1, observed=1`; grep по change-каталогу на `runtime-files|runtime_inventory|packaging/` — 0 совпадений; соседний `split-panel-credentials/tasks.md` требует это явно.

**Предлагаемое исправление:** В задачах 2.1/3.1 и решении 4 указать `packaging/runtime-files.txt` как обязательную точку регистрации нового модуля и проверку `python3 -m tools.runtime_inventory --self-check`.

**Fix witness:** `python3 -m tools.runtime_inventory` (CI-шаг `.github/workflows/lint-and-nonroot.yml:56`) — краснеет без записи в `packaging/runtime-files.txt`.

**Fix constraint:** `packaging/runtime-files.txt:1` «Runtime payload: exact Git paths, one per line. New files require review.»; `tools/runtime_inventory.py:43-45` `missing, extra = expected - set(paths), set(paths) - expected`.

### Nice to have (высокая уверенность)

#### f10. Nice to have — `[review]` — `openspec/changes/preserve-panel-service-hardening/proposal.md:1`

**Что не так:** Заголовки `proposal`/`design`/`tasks` не по конвенции соседних изменений (`# Proposal` / `# Design` / `# Tasks`).

**Сценарий отказа:** Единственное из 10 активных изменений с отступлением: поиск типа документа по первой строке (`head -1` по `openspec/changes/*/tasks.md`) не отличает эти три документа; конвенционная цена — нестандартный вид при сверке семейства change-документов.

**Предлагаемое исправление:** Вернуть первым строкам файлов `# Proposal`, `# Design`, `# Tasks`.

**Fix witness:** N/A.

#### f9. Nice to have — `[review]` — `openspec/changes/preserve-panel-service-hardening/proposal.md:5`

**Что не так:** `docs/BACKLOG.md` #7a не связан с новым change, хотя правило BACKLOG требует ссылку при взятии задачи.

**Сценарий отказа:** Читатель BACKLOG видит #7a как незанятую задачу без ссылки на план (строки 11–13 дублируют задачи change) и может начать дублирующую работу; при слиянии связь с исходной записью остаётся неочевидной.

**Предлагаемое исправление:** В `docs/BACKLOG.md` #7a добавить ссылку на `openspec/changes/preserve-panel-service-hardening` в стиле #9a.

**Fix witness:** N/A.

#### f11. Nice to have — `[review]` — `openspec/changes/preserve-panel-service-hardening/tasks.md:14`

**Что не так:** Задачи 2.4/3.4 не называют проверки производных артефактов приёмки (`catalog check`, `trace --strict`, `test_map`, `readme_audit`, `terminology_guard`).

**Сценарий отказа:** Исполнитель расширяет `tests/cases/catalog.yaml` и/или `check-inventory.yaml` и по списку задач считает работу завершённой без перегенерации `docs/TEST_MAP.md` и проверки трассировки; PR получает красные шаги `catalog check` / `trace --strict` / `test_map check` в CI (`.github/workflows/lint-and-nonroot.yml:93,96,102`) либо уходит в ревью с устаревшим `TEST_MAP.md`. Соседние `split-panel-credentials` и `panel-login-guide` перечисляют эти команды явно.

**Предлагаемое исправление:** Дописать в 2.4/3.4: `python3 -m tools.podman_e2e.catalog check`, `python3 -m tools.podman_e2e.trace --strict`, `python3 -m tools.test_map generate && python3 -m tools.test_map check`, `python3 -m tools.readme_audit`, `python3 -m tools.terminology_guard`.

**Fix witness:** CI-шаги `.github/workflows/lint-and-nonroot.yml:93` (`catalog check`), `:96` (`trace --strict`), `:102` (`test_map check`).

## Needs Human Review (низкая уверенность)

#### f6. Suggestion (low) — `[review]` — `openspec/changes/preserve-panel-service-hardening/design.md:15`

**Что не так:** Дизайн не требует, чтобы `modules/panel.sh` продолжал предоставлять `verify_panel_install_policy` для внешних проб.

**Сценарий отказа:** Приёмочные пробы `panel_policy_command` (`tools/live_vps/deployment.py:248-252`) делают `source <repo>/modules/panel.sh` и сразу вызывают `verify_panel_install_policy /opt/gowave`; это используется в `tools/podman_e2e/aio.py:3390` (AIO-06 требует `returncode == 0`) и `tools/podman_e2e/multi_node.py:3721`. Если при реализации функцию целиком перенесут в новый общий модуль и подключат его только в `gowave-auto.sh`, `modules/recovery.sh` и `assets/backup/gowave-backup.sh`, проба упадёт с `verify_panel_install_policy: command not found`, и AIO-06 покраснеет без нарушения политики Панели.

**Свидетельство:** not run — изменение пока состоит только из документов плана; трассировка: `tools/live_vps/deployment.py:248-252`, `tools/podman_e2e/aio.py:3389-3396`, `tools/podman_e2e/multi_node.py:3721-3723`, grep по change-каталогу не находит требования сохранить функцию в `modules/panel.sh`.

**Предлагаемое исправление:** В решении 1 и задачах 2.1/2.4 явно указать, что `modules/panel.sh` сам подключает общий модуль (или сохраняет обёртку `verify_panel_install_policy`), чтобы пробы, source-ящие только его, продолжали работать.

**Fix witness:** N/A.

#### f12. Suggestion (low) — `[review]` — `openspec/changes/preserve-panel-service-hardening/design.md:17`

**Что не так:** Перечисление «служебных монтирований systemd» задаёт незамкнутую поверхность fail-closed проверки.

**Сценарий отказа:** Если реализатор заведёт закрытый список допустимых `rw`-целей (`/dev`, `/dev/shm`, `/tmp`, `/var/tmp`, частные tmpfs) и будет отклонять любое несоответствие, то на образе с другой версией systemd появится новое служебное `rw`-монтирование — исправный хост получит «защита не подтверждена», установка упадёт на `verify_panel_install_policy "$GOWAVE_DIR"` (`gowave-auto.sh:1058`), а `health` навсегда покажет нарушение. Обратная сторона — список расширяют, пока он не начнёт пропускать настоящее исключение.

**Свидетельство:** not run — изменение пока только в документах плана; трассировка: `gowave-auto.sh:1058` (`verify_panel_install_policy || return 1`), `design.md:17` (решение 2).

**Предлагаемое исправление:** Сузить проверку до замкнутого набора инвариантов по конкретным путям (`/etc` ro; управляемый каталог, `/run/gowave`, метаданные БД) и брать допустимое множество записываемых путей из декларации юнита (`ReadWritePaths`/`RuntimeDirectory` из `systemctl show`), зафиксировав правило для «недекларированный `rw`» и проверив на всех четырёх целевых образах.

**Fix witness:** Приёмочный прогон `install`/`health` на четырёх образах (Ubuntu 24.04/26.04, Debian 12/13): исправный хост → защита подтверждена; с дополнением `ReadWritePaths=/opt` → нарушение.

#### f3. Suggestion (low) — `[probe]` — `openspec/changes/preserve-panel-service-hardening/specs/lifecycle-management/spec.md:11`

**Что не так:** Новое ADDED-требование дублирует уже закреплённые в базовой спеке сценарии про возобновление и повторную установку.

**Сценарий отказа:** После слияния в `openspec/specs/lifecycle-management/spec.md` сосуществуют базовые сценарии «Resume does not restart an unverified Panel» (`:644-649`) и «A rerun keeps the policy and the data mode» (`:670-675`) и новые строки 12 и 17, утверждающие то же поведение другими словами. При следующей правке resume или повторной установки инженер изменит одно место — второе останется с прежним утверждением, и спека начнёт противоречить сама себе.

**Свидетельство:** После `archive` в `openspec/specs/lifecycle-management/spec.md` соседствуют строки 644/649, 670 и новые 774/779/784 с одинаковым исходом (ненулевой код, сохранённая контрольная точка, явный повторный запуск установщика; неизменный `InvocationID`).

**Предлагаемое исправление:** Оставить в новых ADDED-требованиях только дельту (повтор `/opt/gowave` в `ReadWritePaths` принимается, `InvocationID` не меняется) и сослаться на существующие сценарии базовой спеки либо оформить как MODIFIED существующего требования.

**Fix witness:** N/A.

#### f5. Suggestion (low) — `[review]` — `openspec/changes/preserve-panel-service-hardening/specs/lifecycle-management/spec.md:22`

**Что не так:** Управляющая транзакция `domain-change` перезапускает Панель и откатывается без проверки изоляции, но в области требования не названа.

**Сценарий отказа:** На хосте с ослабленной политикой выполняется `gowave-auto.sh domain-change`: `cmd_domain_change` (`gowave-auto.sh:5157`) перезапускает `gowave.service` и проверяет только `is-active`, `verify_panel_startup` и `verify_public_tls_sni`, затем журнал получает `COMMITTED`; `rollback_domain_change` (`gowave-auto.sh:4875-4917`) перезапускает Панель через `execute_file_rollback` и при восстановлении пишет `ROLLED_BACK` без проверки доступности и защиты. При буквальном чтении «откат» покрывает и его; при узком — область не определена: в Goals (`design.md:11`) и решении 4 `domain-change` не назван.

**Свидетельство:** not run — ближайшая возможность — podman-стенд `aio` с systemd для `domain-change`; трассировка: `gowave-auto.sh:5157`, `4879`, `4904-4914` и `modules/recovery.sh:407-411`.

**Предлагаемое исправление:** Либо включить `cmd_domain_change`/`rollback_domain_change` в решение 4 и задачу 3.3 (проверка защиты до `COMMITTED` и после отката), либо явно сузить требование и записать, что `domain-change` в область не входит.

**Fix witness:** N/A.

## Не проверялось

- **Обратный аудит (reverse audit):** не запускался — сбалансированный тир medium пропускает второй проход поиска пропущенного; поэтому вердикт ограничен `Comment`, а не `Approve`.
- Непокрываемых чанков, пропущенных файлов и провалившихся измерений нет (1/1 чанк, все 9 ролей выполнили работу).

## Вердикт

Verdict: Comment — an Approve was NOT available: a dimension nobody reviewed

`baseEvent: APPROVE`, `cappedBy: [unreviewed-dimension]`, `scopeUnproven: true`, `dimensionGapsAreDepthOnly: true`.

## Cost ledger

```
Cost ledger: 248 model calls · 19.4M input (96% cached) · 327k output (234k thinking) · 25 min wall
  main loop: 30 calls · 4.8M in · 37k out
  agent runs: 12
    agent 3c (×2): 62 calls · 5.1M in · 87k out
    agent verify (×2): 52 calls · 4.3M in · 66k out
    agent 1c: 24 calls · 1.6M in · 47k out
    agent 1a: 27 calls · 1.6M in · 37k out
    agent 3b: 23 calls · 1.3M in · 36k out
    agent 3a: 9 calls · 300k in · 8k out
    agent 7: 9 calls · 186k in · 5k out
    agent 2: 5 calls · 98k in · 2k out
    …and 2 more agents · 130k in combined
```
