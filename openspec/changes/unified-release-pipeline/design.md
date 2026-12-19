# Design

## Context

См. `proposal.md — Why`. Текущие ограничения, которые формируют подход:

- `tools/prepare_release.py` принимает любой 40-hex коммит и `release_id` аргументом; `main` не участвует в проверках.
- PR-приёмка в `.github/workflows/podman-acceptance.yml` собирает кандидат `installer-dev-<sha>` и прогоняет 12 ячеек через `.github/actions/podman-acceptance-cell/action.yml`, который скачивает артефакт `installer-runtime-${{ github.run_id }}`.
- `tools/verify_distribution.py` связывает `environment.product` каждого `result.json` с `commit`, SHA-256 архива и суммой `distribution.json`; релизный архив с `release_id = vX.Y.Z` отличается от кандидата, поэтому его приёмка должна пройти на нём самом.
- `tests/test_ci_isolation.py` требует от каждого workflow `permissions: {contents: read}` и запрещает `secrets.`, `vars.`, удалённые команды и `run_live_vps`; `tests/test_ci_workflows.py` требует `concurrency` с отменой для PR, положительные `timeout-minutes` и запрещает `push`-триггеры, кроме `podman-acceptance.yml`.
- `tests/test_readme.py` сверяет блок Quick Start с точным URL `releases/download/v0.4.1/install.sh`.

## Goals / Non-Goals

**Goals:**

- Стабильный релиз собирается только из `main HEAD` и только по тегу `vX.Y.Z`.
- Номер версии существует только как тег и `release_id` в архиве; в исходниках и README его нет.
- Один workflow выпуска в CI: сборка, двойная пересборка runtime, 12 ячеек Podman на релизном архиве, `verify_distribution.py`, черновик Release.
- Публикация остаётся ручным шагом сопровождающего.

**Non-Goals:**

- Автоматический выбор номера версии (major/minor/patch) — решает сопровождающий, ставя тег.
- Публикация dev-сборок (`installer-dev-<sha>`) этим workflow — их по-прежнему собирает PR-приёмка, а публикация dev остаётся ручной.
- Изменение формата архивов, манифеста, sidecar и `verify_distribution.py`.
- Автоматическое обновление исторических записей в `docs/DISTRIBUTION.md`.

## Decisions

### 1. Тег на `main HEAD` — единственный вход в выпуск

Workflow `release.yml` слушает `push: tags: ['v*.*.*']`. Перед сборкой отдельное задание проверяет:

- тег соответствует `^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`;
- `git rev-parse "$TAG^{commit}"` равен `main HEAD` (workflow делает `fetch-depth: 0` и `git fetch origin main:refs/remotes/origin/main`);
- версия строго больше всех существующих тегов `v*.*.*` (сравнение по числам major/minor/patch, а не по строке).

Отказ на любом шаге завершает workflow до сборки. Тег никто, кроме человека, не создаёт и не двигает.

Альтернатива `workflow_dispatch` с полем версии отклонена: тогда тег создаёт CI, и номер перестаёт быть явным действием сопровождающего.

### 2. `prepare_release.py` сам требует `main` для semver

Для `release_id` вида `vX.Y.Z` инструмент разрешает `main` как `refs/heads/main`, иначе `refs/remotes/origin/main`, и отказывает, если запрошенный коммит не равен этой вершине; сообщение называет оба SHA. Проверка «новее прошлых тегов» также живёт в инструменте (по `git tag --list 'v*.*.*'`), поэтому локальная сборка и CI ведут себя одинаково. Для `installer-dev-<commit>` обе проверки пропускаются: кандидат PR-приёмки собирается из коммита ветки.

В workflow `main` и теги доступны благодаря `fetch-depth: 0` и явному `git fetch origin main:refs/remotes/origin/main`.

### 3. Переиспользование cell-action с входом артефакта

`.github/actions/podman-acceptance-cell/action.yml` получает необязательный вход `runtime-artifact` со значением по умолчанию `installer-runtime-${{ github.run_id }}`. PR-workflow не меняется; release-workflow передаёт `release-runtime-${{ github.run_id }}` и свой `artifact-prefix` (`release-aio-`, `release-multi-node-`, `release-panel-only-`).

Имена артефактов строятся по `github.run_id` без `run_attempt` — как в существующем workflow. Это же снимает известную поломку частичного rerun: перезапуск упавшей ячейки снова находит артефакт сборки того же запуска.

### 4. Задания workflow выпуска

1. `validate-and-build` (`timeout-minutes: 20`): проверка тега; `prepare_release.py vX.Y.Z <sha> out` (source) и дважды `--kind runtime` в разные каталоги; `cmp` байтов архивов и sidecar; загрузка артефактов `release-source-<run_id>` и `release-runtime-<run_id>`.
2. Три матрицы `aio`/`multi-node`/`panel-only` × 4 дистрибутива (`needs: validate-and-build`), как в `podman-acceptance.yml`: те же `runs-on`, таймауты (75/120/75 минут) и `require-group: recovery`.
3. `verify-and-draft` (`needs` все матрицы): скачивает runtime-архив и все 12 артефактов ячеек в отдельные каталоги, запускает `python3 tools/verify_distribution.py --archive <архив> --results <каталог>`; ненулевой код останавливает выпуск. При `PASS` рядом с архивом появляется `<архив>.acceptance.json`. Затем создаётся черновик: `gh release create "$TAG" --draft --title "$TAG — ..." --notes-file ...` и `gh release upload` с runtime-архивом, его `.sha256`, `acceptance.json`, source-архивом, его `.sha256` и `install.sh`, извлечённым из коммита. Workflow не содержит команды публикации (`--draft=false` / `gh release edit`).

Токен — только встроенный `GITHUB_TOKEN` (`GH_TOKEN: ${{ github.token }}`); `permissions: contents: write` объявлено только в этом workflow. В `verify-and-draft` тело черновика генерируется из фактов: commit, tree, SHA-256 архива, сумма манифеста, вердикт приёмки и список ассетов; описание можно поправить в черновике до публикации.

### 5. Контрактные тесты обновляются точечно

- `tests/test_ci_isolation.py`: `contents: write` разрешён ровно одному `release.yml`; запреты на `secrets.`, `vars.`, удалённые программы, `run_live_vps` и `schedule` остаются для всех.
- `tests/test_ci_workflows.py`: `push` разрешён `podman-acceptance.yml` (ветка `develop`) и `release.yml` (теги `v*.*.*`); для `release.yml` `cancel-in-progress` обязан быть `false`; добавляются проверки, что workflow вызывает `verify_distribution.py` и не публикует Release.
- `tests/test_release_artifacts.py`: отказ semver-сборки с не-`main` коммита, отказ тега не новее существующего, разрешение `installer-dev-<sha>` с любого коммита.
- `tests/test_readme.py`: ожидаемый блок Quick Start ссылается на `releases/latest/download/install.sh`; README не содержит `releases/download/v<число>`; раздел про `develop` присутствует в обоих языках.

### 6. README и `docs/DISTRIBUTION.md`

Quick Start и повторяющий его блок раздела 6 в обоих README используют `https://github.com/satanmaker/gowave-auto-nginx/releases/latest/download/install.sh`; текст «загрузчик из v0.4.1» заменяется на «загрузчик последнего стабильного выпуска». Отдельным абзацем в разделе установки (и в `docs/DISTRIBUTION.md`) документируется запуск из `develop`: `git clone --branch develop https://github.com/satanmaker/gowave-auto-nginx.git`, затем `sudo bash gowave-auto.sh` из checkout, с предупреждением, что это ещё не выпущенные изменения без гарантий стабильного выпуска. `docs/DISTRIBUTION.md` описывает новый порядок выпуска; исторические записи о прошлых выпусках сохраняются.

## Risks / Trade-offs

- [Release workflow имеет `contents: write`] → Доступ ограничен триггером по тегу `v*.*.*`, отсутствием `secrets.`/`vars.` и изоляционными тестами; команды публикации в workflow нет, только создание черновика. Кто может пушить теги, тот и запускает выпуск — это и есть право выпускать.
- [Релизная матрица дублирует PR-матрицу по объёму] → PR-матрица доказывает код на кандидате `installer-dev-<sha>`, релизная — точные публикуемые байты `vX.Y.Z`; вторая выполняется один раз автоматически в CI (~30 мин на 12 раннерах), без локального пула `/24`.
- [Черновик остаётся неопубликованным, если забыть нажать Publish] → Это осознанное свойство: публикация требует отдельного действия сопровождающего; незавершённый черновик виден в Releases.
- [Тег поставлен не на тот коммит или забыт fetch `main`] → Проверка в workflow и в `prepare_release.py` отказывает до сборки и называет оба SHA.
- [Существующие workflow-тесты ожидают строгий read-only] → Они обновляются этим же change'ом и фиксируют исключение явно, а не ослабляют проверку целиком.

## Migration Plan

1. Изменения вносятся одним PR в `develop` (squash) и промотируются в `main` merge-коммитом, как обычно.
2. Текущий выпуск v0.4.2 завершается по действующей процедуре; новый конвейер применяется к следующему тегу.
3. Откат — revert PR: ручная процедура из `docs/DISTRIBUTION.md` и `prepare_release.py` без проверки `main` восстанавливаются; уже созданные черновики не затрагиваются.
