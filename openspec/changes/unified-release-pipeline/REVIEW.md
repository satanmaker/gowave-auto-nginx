# Ревью спецификации `unified-release-pipeline`

**Дата:** 2026-12-19
**База:** ветка `feature/unified-release-pipeline`, коммит `26cc2a8`
**Объект:** `openspec/changes/unified-release-pipeline/` (proposal, design, три дельты, tasks) — реализации ещё нет.

## Что проверено

- `openspec validate unified-release-pipeline --strict` — valid локальным OpenSpec 2.4.1 и версией из CI 2.3.0; `openspec validate --all --strict` — 22/22; `python3 tests/run_ci.py --check-completeness` — PASS.
- MODIFIED-дельты сохраняют все сценарии основных спек; новые требования короче 500 символов.
- Утверждения сверены с `tools/prepare_release.py`, `install.sh`, `tools/verify_distribution.py`, `.github/workflows/podman-acceptance.yml`, `.github/actions/podman-acceptance-cell/action.yml`, `tests/test_ci_workflows.py`, `tests/test_readme.py`, `tools/podman_e2e/{image_cache,groups,distribution_bootstrap_probe}.py` и ассетами реального релиза `v0.4.2`.
- Полный конвейер `/review` (субагенты, план, verify) не запускался: цель — закоммиченная спецификация в другом worktree, локального diff/плана нет; ревью выполнено прямым чтением и проверками.

## Summary

Спецификация в целом цельная: она даёт `main` как стабильную линию с версией-тегом, `develop` как линию разработки, один self-extracting `install.sh` и убирает загружаемые tar.gz из Release. Но в дизайне workflow есть два дефекта, из-за которых выпуск либо не запустится вообще, либо развалится на холодном кэше, плюс несколько несогласованностей и пробелов, которые лучше исправить до реализации.

Цель «не задваивать прогоны» выполнена лишь частично: релизная матрица 12 ячеек по-прежнему дублирует PR-матрицу. Это осознанно вынесено в Risks и обосновано привязкой приёмки к точному digest, но само дублирование остаётся; если оно принципиально, нужно отдельное решение, а не только перенос в CI.

---

## Critical

### C1. Проверка «версия строго новее всех существующих тегов» отвергает сам выпускаемый тег

**Где:** `design.md:39`, `design.md:47`, `tasks.md:6`, `tasks.md:19`, `specs/release-artifacts/spec.md:73,87`.

Workflow запускается по `push` тега `v*.*.*`. К моменту проверки этот тег уже существует в репозитории (его получает checkout, а `fetch-depth: 0` тянет теги), поэтому `git tag --list 'v*.*.*'` содержит сам выпускаемый тег. Правило «версия строго больше всех существующих тегов» и в workflow, и в `prepare_release.py` отвергнет его.

**Сценарий отказа:** пуш `v0.5.0` на `main HEAD` → checkout получает тег `v0.5.0` → максимальный существующий тег — `v0.5.0` → условие `v0.5.0 > v0.5.0` ложно → `validate-and-build` падает до сборки, черновик не создаётся. Ни один релиз не проходит.

**Как исправить:** сравнивать со всеми тегами, **кроме запрошенного `release_id`** (или с максимумом тегов строго меньше запрошенного). Явно записать «кроме самого выпускаемого тега» в design/spec/tasks. Добавить сценарий и тест: сборка `v0.5.0` при уже существующем теге `v0.5.0` и отсутствии более новых проходит; при существующем `v0.6.0` — отказ; при другом теге с той же версией — отказ. Сейчас `tasks.md:6` («тест на равную») кодирует как раз отказ на собственном теге.

### C2. В `release.yml` отсутствует задание прогрева кэша базовых образов

**Где:** `design.md:93-94`, `tasks.md:19`; сравнить с `.github/workflows/podman-acceptance.yml:29-75`, `.github/actions/podman-acceptance-cell/action.yml:44-50`, `tools/podman_e2e/image_cache.py:89-101`.

В `podman-acceptance.yml` есть job `base-images`, который при промахе кэша тянет и сохраняет `gowave-base-images-<hash>`. Composite action ячейки только восстанавливает кэш и вызывает `image_cache --load`. Функция `load()` на отсутствующем каталоге молча возвращает 0 образов и завершается успешно.

**Сценарий отказа:** первый релиз после изменения `tests/cases/images.lock.yaml` или после истечения кэша (7 дней без обращений) → cache miss → все 12 ячеек одновременно тянут образы с Docker Hub → `toomanyrequests` на инициализации образа (ровно инцидент 2026-11-28, ради которого в PR-workflow есть `base-images`) → релиз падает после многочасового прогона.

**Как исправить:** добавить в `release.yml` job подготовки кэша (pull/save через `image_cache --save`) и сделать три матрицы `needs: [validate-and-build, base-images]`, либо включить прогрев кэша в `validate-and-build`; альтернативно — научить cell-action при cache miss выполнять pull/save. Отразить в `design.md` и `tasks.md`.

---

## Suggestion

### S1. Матрица 12 ячеек не исполняет публикуемый self-extracting `install.sh`

**Где:** `proposal.md:7`, `design.md:87,94-95`, `specs/release-artifacts/spec.md:95-107`; `tools/podman_e2e/distribution_bootstrap_probe.py:107,117`.

Ячейки получают `--runtime-archive` (runtime tar.gz) и запускают продукт из него. `DIST-BOOTSTRAP` запускает `/repo/install.sh` — шаблон из checkout, а не собранный self-extracting `install.sh`. Новый код обёртки (чтение своего файла, разбор base64/заголовка, выбор встроенного payload, проверка sidecar) не исполняется ни в одной из 12 ячеек: его проверяют только `verify_distribution.py --installer` структурно и unit-тесты на фикстуре.

**Сценарий отказа:** ошибка в обёртке (путь к самому себе, декодирование base64, извлечение payload под root/в контейнере, разбор sidecar) не ловится 12 ячейками — они тестируют байты runtime-архива — и уходит в опубликованный `install.sh`. Формулировка proposal «приёмка идёт в CI на точном публикуемом артефакте» для обёртки неверна.

**Как исправить:** добавить в релизную ячейку (хотя бы `aio`, лучше во все или отдельным шагом) запуск собранного `install.sh` из релизного артефакта; либо явно сузить формулировку до «точные байты встроенного runtime-payload», а покрытие обёртки оставить unit-тестам и `verify_distribution --installer`.

### S2. `verify-and-draft` не описывает установку Python/PyYAML

**Где:** `design.md:95`, `tasks.md:19`; `tools/verify_distribution.py:13` (`import yaml`).

`verify-and-draft` вызывает `python3 tools/verify_distribution.py ...`, который на верхнем уровне импортирует `yaml`. В описании job'а нет установки Python/PyYAML, тогда как существующие recovery-job'ы в `podman-acceptance.yml` ставят PyYAML явно.

**Сценарий отказа:** на чистом `ubuntu-24.04` runner'е PyYAML отсутствует → после 12 зелёных ячеек `verify-and-draft` падает с `ModuleNotFoundError: No module named 'yaml'`, черновик не создаётся.

**Как исправить:** добавить в `verify-and-draft` шаг `actions/setup-python` + `pip install PyYAML` (или `apt-get install python3-yaml`) и упомянуть это в `tasks.md:19`.

### S3. Устаревшие привязки к `v0.4.1`/`v0.4.2`

**Где:** `design.md:76,125`, `tasks.md:26`, `docs/DISTRIBUTION.md:11-13`.

Спека называет legacy «v0.4.1 и ранее», но `v0.4.2` уже опубликован по старой процедуре и **не содержит** `install.sh.sha256` (ассеты: runtime/source tar.gz, acceptance.json, install.sh — проверено через `gh release view v0.4.2`). Migration Plan при этом говорит «Текущий выпуск v0.4.2 завершается», хотя он уже выпущен. В `docs/DISTRIBUTION.md:11-13` остаётся активная инструкция скачать загрузчик `releases/download/v0.4.1/install.sh`, а task 4.2 не говорит явно её заменить (сохраняются только исторические записи).

**Сценарий отказа:** реализация буквально трактует «v0.4.1 и ранее» и для `--installer-version v0.4.2` ищет `install.sh.sha256` → точный выбор последнего legacy-выпуска ломается. Читатель `docs/DISTRIBUTION.md` скачивает загрузчик v0.4.1 вместо latest stable.

**Как исправить:** определять legacy по отсутствию ассета `install.sh.sha256` («например, v0.4.2 и ранее»), обновить Migration Plan («v0.4.2 уже выпущен; новый конвейер — к следующему тегу») и явно заменить активную ссылку на загрузчик в `docs/DISTRIBUTION.md` на `releases/latest/download/install.sh`, оставив v0.4.x только в исторических записях.

### S4. Приоритет локального `main` противоречит «локальная сборка и CI ведут себя одинаково»

**Где:** `design.md:47`, `tasks.md:5`.

Правило «`refs/heads/main`, иначе `refs/remotes/origin/main`» и утверждение об одинаковом поведении неверны, когда локальный `main` расходится с `origin/main`.

**Сценарий отказа:** локальный `main` отстал от `origin/main` → сборка с вершины `origin/main` отклоняется как не-main; или локальный `main` содержит незапушенный коммит → инструмент принимает его как стабильный, хотя на remote main его нет.

**Как исправить:** предпочитать `refs/remotes/origin/main` (или требовать совпадения локального и remote `main`, отказывая при расхождении), явно описать правило; в тестах покрыть оба ref и расхождение.

### S5. Проверка задачи 3.1 «`test_ci_workflows` остаются зелёными» неверна

**Где:** `tasks.md:18` vs `tests/test_ci_workflows.py:66`.

Task 3.1 меняет шаг скачивания в cell-action на `${{ inputs.runtime-artifact }}` и заявляет, что `test_ci_workflows` остаются зелёными. Но `test_cells_download_one_shared_runtime_candidate` сравнивает `uploads[0]["with"]["name"]` (`installer-runtime-${{ github.run_id }}`) с `downloads[0]["with"]["name"]`; после замены на выражение они не равны, тест красный до task 3.4.

**Сценарий отказа:** выполнение 3.1 с указанной проверкой падает; реализация либо ломает порядок задач, либо правит тест вне задачи.

**Как исправить:** перенести обновление ассерта в 3.1 (сравнивать с дефолтом входа или проверять выражение) либо изменить формулировку проверки 3.1.

### S6. «Python читает свой файл по `$0`» невыполнимо при текущем запуске

**Где:** `design.md:66`, `tasks.md:12`; `install.sh:10` (`exec python3 - "$@" <<'PY'`).

Heredoc в кавычках не раскрывает `$0`, а `python3 -` даёт `sys.argv[0] == '-'`; Python не видит shell-переменную `$0`.

**Сценарий отказа:** реализация пытается читать `sys.argv[0]`/`$0` и не находит файл в self-extracting режиме; либо получает путь только после правки запуска, которая не описана в спеке.

**Как исправить:** явно описать передачу пути (`exec python3 - "$0" "$@"` с корректировкой разбора аргументов или переменная окружения `GOWAVE_SELF="$0"`), отразить в task 2.1.

### S7. `require-group: recovery` может быть ошибочно применён к panel-only

**Где:** `design.md:94`; `tools/podman_e2e/groups.py:58-68`; `.github/workflows/podman-acceptance.yml:119-140`.

Фраза «Три матрицы `aio`/`multi-node`/`panel-only` … и `require-group: recovery`» читается как требование recovery для всех трёх, но `groups.required_ids('recovery', 'panel-only')` бросает `ValueError` (для panel-only recovery-группы нет), и в существующем workflow panel-only-job `require-group` не передаёт.

**Сценарий отказа:** при буквальном переносе `require-group: recovery` на panel-only ячейки падают на старте конфигурационной ошибкой, релиз не доходит до `verify-and-draft`.

**Как исправить:** явно написать, что `require-group: recovery` передаётся только для `aio` и `multi-node`; для `panel-only` не передаётся.

### S8. GitHub всё равно оставит автоматический `Source code (tar.gz)` на странице Release

**Где:** `design.md:77`, `tasks.md:26`; цель оператора «избавиться от архива tar.gz».

После удаления загружаемых source/runtime tar.gz GitHub автоматически показывает на странице каждого Release ссылки «Source code (tar.gz)» и «Source code (zip)» — они генерируются по тегу и через API не удаляются. Спека говорит «GitHub отдаёт исходники по тегу сам», но не проговаривает, что tar.gz на странице Release останется.

**Сценарий отказа:** оператор после выпуска видит `Source code (tar.gz)` и считает, что цель «убрать tar.gz» не достигнута, или пытается удалить автоархив через API.

**Как исправить:** в `docs/DISTRIBUTION.md` и/или спеке явно указать, что «нет tar.gz» относится к загружаемым ассетам проекта; автоматический source-архив GitHub остаётся и workflow не управляется.

---

## Nice to have

### N1. `permissions: contents: write` на уровне всего workflow, а не только `verify-and-draft`

**Где:** `design.md:97`, `specs/ci-pipeline/spec.md:7`.

Запись нужна только job'у, создающему черновик, но `contents: write` объявлено на уровне workflow — write-токен получают и матрицы, и сборка. Минимальные привилегии лучше: `contents: read` на уровне workflow и `contents: write` только у `verify-and-draft` (потребует правки `test_ci_isolation` — проверять job-level permissions).

### N2. Строгое `tag == main HEAD` ломает повторный запуск после движения `main`

**Где:** `design.md:38`, `design.md:49`.

Если после постановки тега `main` ушёл вперёд (например, отдельным docs-PR после релиза, как было с v0.4.2), повторный запуск workflow по этому тегу откажет до сборки. Это стоит либо явно записать в Risks («не двигать main до завершения черновика»), либо разрешить повторный запуск, когда тег — последний стабильный и его коммит достижим из `main`.

---

## Устранение замечаний (2026-12-19)

Все замечания перепроверены по коду и подтверждены; исправлены в proposal, design, дельтах и tasks.

- **C1** — собственный тег исключён из проверки новизны; добавлены сценарии «Own tag is excluded from the freshness check» и тест-требование в задаче 1.2.
- **C2** — в `release.yml` добавлен job `base-images` (прогрев кэша по образцу `podman-acceptance.yml`), матрицы зависят от него через `needs`; отражено в design, ci-pipeline и задаче 3.2.
- **S1** — cell-action получил вход `installer-artifact`; `DIST-BOOTSTRAP` в aio-ячейках исполняет собранный self-extracting `install.sh` без селектора при заблокированной сети и проверяет отказ копии с изменённым байтом (design §5, дельта `release-artifacts`, задачи 2.4, 3.1, 3.2).
- **S2** — `verify-and-draft` ставит `setup-python` и PyYAML (design §6, задача 3.2).
- **S3** — legacy определяется по отсутствию ассета `install.sh.sha256` (`v0.4.2` и ранее); Migration Plan говорит, что `v0.4.2` уже опубликован; задача 4.2 заменяет активную ссылку `docs/DISTRIBUTION.md` на `releases/latest/download/install.sh`.
- **S4** — `prepare_release.py` предпочитает `origin/main` и отказывает при расхождении с локальным `main` (design §2, задача 1.1, сценарий «Diverged local main is refused»).
- **S5** — задача 3.1 сама обновляет ассерт `test_cells_download_one_shared_runtime_candidate` под дефолт входа `runtime-artifact`.
- **S6** — путь к файлу передаётся явно: `exec python3 - "$0" "$@"` (design §3, задача 2.1).
- **S7** — `require-group: recovery` только для `aio` и `multi-node`, для `panel-only` не передаётся (design §6, ci-pipeline, задача 3.2).
- **S8** — зафиксировано, что автоматические `Source code (tar.gz)/(zip)` GitHub остаются и не являются загружаемыми ассетами (design Non-Goals, дельта `installer-distribution`, задача 4.2).
- **N1** — `permissions: contents: read` на уровне workflow, `contents: write` только у job `verify-and-draft` (design §6, ci-pipeline, задачи 3.2–3.3).
- **N2** — коммит тега должен быть достижим из `main HEAD` (равен или предок), что допускает повторный запуск после движения `main`; добавлены сценарий «Rerun after main moved forward passes» и риск в design.
