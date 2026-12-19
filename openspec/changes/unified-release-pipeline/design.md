# Design

## Context

См. `proposal.md — Why`. Текущие ограничения, которые формируют подход:

- `tools/prepare_release.py` принимает любой 40-hex коммит и `release_id` аргументом; `main` не участвует в проверках.
- Единицей поставки сейчас служат runtime-архив tar.gz с `distribution.json` и sidecar, а также отдельный source-архив. `install.sh` (17 КБ) — загрузчик: он скачивает runtime-архив и sidecar с GitHub, проверяет их и размещает файлы в `/opt/gowave-auto-nginx-dist/releases/<commit>-<archive-sha256>/`.
- PR-приёмка в `.github/workflows/podman-acceptance.yml` собирает кандидат `installer-dev-<sha>` и прогоняет 12 ячеек через `.github/actions/podman-acceptance-cell/action.yml`, который скачивает артефакт `installer-runtime-${{ github.run_id }}`.
- `tools/verify_distribution.py` связывает `environment.product` каждого `result.json` с `commit`, SHA-256 архива и суммой `distribution.json`; релизный архив с `release_id = vX.Y.Z` отличается от кандидата, поэтому его приёмка должна пройти на нём самом.
- `tests/test_ci_isolation.py` требует от каждого workflow `permissions: {contents: read}` и запрещает `secrets.`, `vars.`, удалённые команды и `run_live_vps`; `tests/test_ci_workflows.py` требует `concurrency` с отменой для PR, положительные `timeout-minutes` и запрещает `push`-триггеры, кроме `podman-acceptance.yml`.
- `tests/test_readme.py` сверяет блок Quick Start с точным URL `releases/download/v0.4.1/install.sh`.

## Goals / Non-Goals

**Goals:**

- Стабильный релиз собирается только из `main HEAD` и только по тегу `vX.Y.Z`.
- Номер версии существует только как тег и `release_id` во встроенном payload; в исходниках и README его нет.
- Единственный публикуемый ассет установщика — самодостаточный `install.sh` со встроенным runtime-payload и sidecar `install.sh.sha256`; source- и runtime-архивы в Release не публикуются.
- Один workflow выпуска в CI: сборка, двойная пересборка payload и `install.sh`, 12 ячеек Podman на релизном payload, `verify_distribution.py --installer`, черновик Release.
- Публикация остаётся ручным шагом сопровождающего.

**Non-Goals:**

- Автоматический выбор номера версии (major/minor/patch) — решает сопровождающий, ставя тег.
- Публикация dev-сборок (`installer-dev-<sha>`) этим workflow — их по-прежнему собирает PR-приёмка, а публикация dev остаётся ручной.
- Изменение формата runtime-payload, манифеста и `distribution.json` (payload остаётся прежним tar.gz с `distribution.json`).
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

### 3. Единица поставки — self-extracting `install.sh`

`tools/prepare_release.py --kind installer` собирает runtime-payload тем же кодом, что `--kind runtime` (детерминированный tar.gz с `distribution.json`), и упаковывает его в шаблон `install.sh` из того же коммита:

```text
шаблон install.sh (bash + python, без payload)
# __GOWAVE_PAYLOAD_BEGIN__
# release vX.Y.Z
# commit <40-hex>
# tree <40-hex>
# digest <sha256 runtime-payload>
# <base64 строки payload, каждая строка с префиксом "# ">
# __GOWAVE_PAYLOAD_END__
```

- Строки payload начинаются с `# `, поэтому файл остаётся синтаксически корректным bash-скриптом (`bash -n` проходит), а python читает свой файл по `$0`, находит маркеры и декодирует base64.
- Рядом пишется `install.sh.sha256`: SHA-256 всего файла `install.sh`, `# commit`, `# tree`, `# kind installer`, `# release <release_id>`.
- Имя и сумма runtime-payload остаются прежними (tar.gz с `distribution.json`), поэтому `result.json` ячеек и `verify_distribution.py` продолжают связывать приёмку с теми же `runtime_archive_sha256` и `runtime_manifest_sha256`. Каталог размещения остаётся `<commit>-<payload-sha256>`, повторный вход — прежним.
- Сборка детерминирована: payload детерминирован, шаблон берётся из коммита, base64 и заголовок фиксированы; две сборки `--kind installer` из одного коммита побайтово равны.

Поведение установщика:

- Запуск self-extracting `install.sh` без селектора версии использует встроенный payload своей версии (проверяет встроенный SHA-256, `commit`/`tree`/`release` и перечень файлов) и не обращается к сети за payload.
- Шаблон без payload (файл из репозитория или из размещённого комплекта) и явный `--installer-version stable` выбирают последний stable Release через GitHub API и скачивают его `install.sh` и `install.sh.sha256`.
- Явный `--installer-version vX.Y.Z` или `--installer-dev-commit SHA40` скачивает `install.sh` и `install.sh.sha256` выбранного Release, проверяет SHA-256 файла и происхождение из sidecar, затем извлекает и проверяет payload.
- Для старых выпусков (v0.4.1 и ранее), где нет `install.sh.sha256`, сохраняется прежняя схема выбора runtime-архива и его sidecar, чтобы точный выбор опубликованной версии не сломался.
- `source-архив` остаётся выходом `prepare_release.py --kind source`, но в Release не публикуется: GitHub отдаёт исходники по тегу сам.

### 4. `verify_distribution.py` проверяет `install.sh`

Добавляется режим `--installer install.sh`: инструмент читает sidecar `install.sh.sha256`, сверяет SHA-256 файла, разбирает встроенный payload, сверяет его SHA-256 и заголовок с sidecar и манифестом и применяет ту же проверку 12 ячеек, что и для tar.gz. В отчёт `install.sh.acceptance.json` дополнительно записывается `installer_sha256`; `runtime_archive_sha256` и `runtime_manifest_sha256` относятся к встроенному payload и совпадают с `environment.product` ячеек. Режим `--archive` для tar.gz сохраняется для внутреннего payload и обратной совместимости.

### 5. Переиспользование cell-action с входом артефакта

`.github/actions/podman-acceptance-cell/action.yml` получает необязательный вход `runtime-artifact` со значением по умолчанию `installer-runtime-${{ github.run_id }}`. PR-workflow не меняется; release-workflow передаёт `release-runtime-${{ github.run_id }}` и свой `artifact-prefix` (`release-aio-`, `release-multi-node-`, `release-panel-only-`).

Матрица ячеек по-прежнему получает runtime-payload tar.gz как внутренний артефакт CI: он не публикуется в Release, но остаётся точными байтами, встроенными в `install.sh`, и ячейки измеряют именно их.

Имена артефактов строятся по `github.run_id` без `run_attempt` — как в существующем workflow. Это же снимает известную поломку частичного rerun: перезапуск упавшей ячейки снова находит артефакт сборки того же запуска.

### 6. Задания workflow выпуска

1. `validate-and-build` (`timeout-minutes: 20`): проверка тега; `prepare_release.py vX.Y.Z <sha> out --kind runtime` дважды в разные каталоги и `cmp` байтов архивов и sidecar; `prepare_release.py vX.Y.Z <sha> out --kind installer` дважды в разные каталоги и `cmp` байтов `install.sh` и sidecar; загрузка артефактов `release-runtime-<run_id>` и `release-installer-<run_id>`.
2. Три матрицы `aio`/`multi-node`/`panel-only` × 4 дистрибутива (`needs: validate-and-build`), как в `podman-acceptance.yml`: те же `runs-on`, таймауты (75/120/75 минут) и `require-group: recovery`; каждая ячейка получает `runtime-artifact: release-runtime-${{ github.run_id }}`.
3. `verify-and-draft` (`needs` все матрицы): скачивает `install.sh` с sidecar и все 12 артефактов ячеек в отдельные каталоги, запускает `python3 tools/verify_distribution.py --installer install.sh --results <каталог>`; ненулевой код останавливает выпуск. При `PASS` рядом появляется `install.sh.acceptance.json`. Затем создаётся черновик: `gh release create "$TAG" --draft --title "$TAG — ..." --notes-file ...` и `gh release upload` только с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`. Source- и runtime-архивы в черновик не загружаются. Workflow не содержит команды публикации (`--draft=false` / `gh release edit`).

Токен — только встроенный `GITHUB_TOKEN` (`GH_TOKEN: ${{ github.token }}`); `permissions: contents: write` объявлено только в этом workflow. В `verify-and-draft` тело черновика генерируется из фактов: commit, tree, SHA-256 `install.sh`, SHA-256 payload, сумма манифеста, вердикт приёмки и список ассетов; описание можно поправить в черновике до публикации.

### 7. Контрактные тесты обновляются точечно

- `tests/test_release_artifacts.py`: отказ semver-сборки с не-`main` коммита, отказ тега не новее существующего, разрешение `installer-dev-<sha>` с любого коммита; сборка `--kind installer` детерминирована, извлечённый payload побайтово равен `--kind runtime`, sidecar называет commit/tree/kind installer/release.
- `tests/test_distribution_verification.py`: `--installer` извлекает payload, сверяет sidecar и встроенный digest, пишет `install.sh.acceptance.json` с `installer_sha256`; повреждённый файл или несовпавший заголовок отвергаются.
- `tests/test_distribution_bootstrap.py`: фикстуры Release собирают self-extracting `install.sh` и sidecar; проверяются запуск без селектора на встроенном payload, выбор версии через скачивание `install.sh`, legacy-релиз с runtime-архивом и отказ на повреждённом payload.
- `tests/test_ci_isolation.py`: `contents: write` разрешён ровно одному `release.yml`; запреты на `secrets.`, `vars.`, удалённые программы, `run_live_vps` и `schedule` остаются для всех.
- `tests/test_ci_workflows.py`: `push` разрешён `podman-acceptance.yml` (ветка `develop`) и `release.yml` (теги `v*.*.*`); для `release.yml` `cancel-in-progress` обязан быть `false`; workflow вызывает `verify_distribution.py --installer`, загружает только `install.sh`, sidecar и `acceptance.json` и не публикует Release.
- `tests/test_readme.py`: ожидаемый блок Quick Start ссылается на `releases/latest/download/install.sh`; README не содержит `releases/download/v<число>`; раздел про `develop` присутствует в обоих языках.

### 8. README и `docs/DISTRIBUTION.md`

Quick Start и повторяющий его блок раздела 6 в обоих README используют `https://github.com/satanmaker/gowave-auto-nginx/releases/latest/download/install.sh`; текст «загрузчик из v0.4.1» заменяется на «загрузчик последнего стабильного выпуска». Отдельным абзацем в разделе установки (и в `docs/DISTRIBUTION.md`) документируется запуск из `develop`: `git clone --branch develop https://github.com/satanmaker/gowave-auto-nginx.git`, затем `sudo bash gowave-auto.sh` из checkout, с предупреждением, что это ещё не выпущенные изменения без гарантий стабильного выпуска. `docs/DISTRIBUTION.md` описывает новый порядок выпуска и единственный ассет `install.sh`; исторические записи о прошлых выпусках сохраняются.

## Risks / Trade-offs

- [Release workflow имеет `contents: write`] → Доступ ограничен триггером по тегу `v*.*.*`, отсутствием `secrets.`/`vars.` и изоляционными тестами; команды публикации в workflow нет, только создание черновика. Кто может пушить теги, тот и запускает выпуск — это и есть право выпускать.
- [Размер `install.sh` около 0,8 МБ вместо 17 КБ] → Пользователь по-прежнему скачивает и запускает один файл; runtime-payload внутри сжат и проверяется до распаковки; sidecar `install.sh.sha256` позволяет проверить файл целиком.
- [Старые выпуски не имеют `install.sh.sha256`] → Для них сохраняется прежний путь выбора runtime-архива и его sidecar; новый self-extracting установщик выбирает их без регрессии.
- [Релизная матрица дублирует PR-матрицу по объёму] → PR-матрица доказывает код на кандидате `installer-dev-<sha>`, релизная — точные публикуемые байты payload `vX.Y.Z`; вторая выполняется один раз автоматически в CI (~30 мин на 12 раннерах), без локального пула `/24`.
- [Черновик остаётся неопубликованным, если забыть нажать Publish] → Это осознанное свойство: публикация требует отдельного действия сопровождающего; незавершённый черновик виден в Releases.
- [Тег поставлен не на тот коммит или забыт fetch `main`] → Проверка в workflow и в `prepare_release.py` отказывает до сборки и называет оба SHA.
- [Существующие workflow-тесты ожидают строгий read-only] → Они обновляются этим же change'ом и фиксируют исключение явно, а не ослабляют проверку целиком.

## Migration Plan

1. Изменения вносятся одним PR в `develop` (squash) и промотируются в `main` merge-коммитом, как обычно.
2. Текущий выпуск v0.4.2 завершается по действующей процедуре; новый конвейер применяется к следующему тегу.
3. Откат — revert PR: ручная процедура из `docs/DISTRIBUTION.md` и прежний `prepare_release.py` без проверки `main` восстанавливаются; уже созданные черновики не затрагиваются.
