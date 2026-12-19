# Design

## Context

См. `proposal.md — Why`. Текущие ограничения, которые формируют подход:

- `tools/prepare_release.py` принимает любой 40-hex коммит и `release_id` аргументом; `main` не участвует в проверках.
- Единицей поставки сейчас служат runtime-архив tar.gz с `distribution.json` и sidecar, а также отдельный source-архив. `install.sh` (17 КБ) — загрузчик: он скачивает runtime-архив и sidecar с GitHub, проверяет их и размещает файлы в `/opt/gowave-auto-nginx-dist/releases/<commit>-<archive-sha256>/`.
- PR-приёмка в `.github/workflows/podman-acceptance.yml` собирает кандидат `installer-dev-<sha>` и прогоняет 12 ячеек через `.github/actions/podman-acceptance-cell/action.yml`, который скачивает артефакт `installer-runtime-${{ github.run_id }}`. Там же job `base-images` прогревает кэш базовых образов; composite action только восстанавливает кэш и вызывает `image_cache --load`, который на пустом каталоге молча возвращает пустой список.
- `tools/verify_distribution.py` связывает `environment.product` каждого `result.json` с `commit`, SHA-256 архива и суммой `distribution.json`; релизный архив с `release_id = vX.Y.Z` отличается от кандидата, поэтому его приёмка должна пройти на нём самом. Скрипт импортирует `yaml` на верхнем уровне.
- `tests/test_ci_isolation.py` требует от каждого workflow `permissions: {contents: read}` и запрещает `secrets.`, `vars.`, удалённые команды и `run_live_vps`; `tests/test_ci_workflows.py` требует `concurrency` с отменой для PR, положительные `timeout-minutes` и запрещает `push`-триггеры, кроме `podman-acceptance.yml`, а `test_cells_download_one_shared_runtime_candidate` сравнивает имя загружаемого артефакта с именем скачиваемого буквально.
- `tests/test_readme.py` сверяет блок Quick Start с точным URL `releases/download/v0.4.1/install.sh`.

## Goals / Non-Goals

**Goals:**

- Стабильный релиз собирается только из `main` (коммит тега достижим из `main HEAD`) и только по тегу `vX.Y.Z`.
- Номер версии существует только как тег и `release_id` во встроенном payload; в исходниках и README его нет.
- Единственный публикуемый ассет установщика — самодостаточный `install.sh` со встроенным runtime-payload и sidecar `install.sh.sha256`; source- и runtime-архивы в Release не публикуются.
- Один workflow выпуска в CI: сборка, двойная пересборка payload и `install.sh`, 12 ячеек Podman на релизном payload (в aio-ячейках дополнительно исполняется собранный self-extracting `install.sh`), `verify_distribution.py --installer`, черновик Release.
- Публикация остаётся ручным шагом сопровождающего.

**Non-Goals:**

- Автоматический выбор номера версии (major/minor/patch) — решает сопровождающий, ставя тег.
- Публикация dev-сборок (`installer-dev-<sha>`) этим workflow — их по-прежнему собирает PR-приёмка, а публикация dev остаётся ручной.
- Изменение формата runtime-payload, манифеста и `distribution.json` (payload остаётся прежним tar.gz с `distribution.json`).
- Автоматическое обновление исторических записей в `docs/DISTRIBUTION.md`.
- Удаление автоматического source-архива GitHub (`Source code (tar.gz)` / `(zip)` на странице Release): он генерируется по тегу и API не управляется; «нет tar.gz» относится к загружаемым ассетам проекта.

## Decisions

### 1. Тег на `main` — единственный вход в выпуск

Workflow `release.yml` слушает `push: tags: ['v*.*.*']`. Перед сборкой отдельное задание проверяет:

- тег соответствует `^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`;
- коммит тега (`git rev-parse "$TAG^{commit}"`) достижим из вершины `main`: равен `main HEAD` или является его предком (workflow делает `fetch-depth: 0` и `git fetch origin main:refs/remotes/origin/main`); тег с коммита невлитой ветки отвергается, а повторный запуск после движения `main` вперёд остаётся возможным;
- версия строго больше всех прочих стабильных тегов `v*.*.*`, кроме самого выпускаемого тега (сравнение по числам major/minor/patch, а не по строке). Собственный тег уже присутствует в checkout по push и из сравнения исключается.

Отказ на любом шаге завершает workflow до сборки и называет оба SHA и максимальный существующий тег. Тег никто, кроме человека, не создаёт и не двигает.

Альтернатива `workflow_dispatch` с полем версии отклонена: тогда тег создаёт CI, и номер перестаёт быть явным действием сопровождающего.

### 2. `prepare_release.py` сам требует `main` для semver

Для `release_id` вида `vX.Y.Z` инструмент определяет вершину `main` так: предпочитает `refs/remotes/origin/main`; если есть и `refs/heads/main`, и он расходится с remote, — отказ с обоими SHA; если remote-ref отсутствует, берётся `refs/heads/main`. Запрошенный коммит должен быть равен этой вершине или быть её предком, иначе отказ с обоими SHA. Проверка «новее прочих тегов» также живёт в инструменте (по `git tag --list 'v*.*.*'`, исключая сам запрошенный `release_id`), поэтому локальная сборка и CI ведут себя одинаково. Для `installer-dev-<commit>` обе проверки пропускаются: кандидат PR-приёмки собирается из коммита ветки.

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

- Строки payload начинаются с `# `, поэтому файл остаётся синтаксически корректным bash-скриптом (`bash -n` проходит).
- Шаблон запускает python как `exec python3 - "$0" "$@" <<'PY'`: при heredoc в кавычках `$0` в теле не раскрывается, а `python3 -` даёт `sys.argv[0] == '-'`, поэтому путь к самому файлу передаётся явным первым аргументом (`sys.argv[1]`), остальные аргументы — со сдвигом на один. В режиме шаблона без payload (`sys.argv[1]` — путь к самому файлу, в нём нет маркеров) первый аргумент отбрасывается и разбор идёт как раньше.
- Рядом пишется `install.sh.sha256`: SHA-256 всего файла `install.sh`, `# commit`, `# tree`, `# kind installer`, `# release <release_id>`.
- Имя и сумма runtime-payload остаются прежними (tar.gz с `distribution.json`), поэтому `result.json` ячеек и `verify_distribution.py` продолжают связывать приёмку с теми же `runtime_archive_sha256` и `runtime_manifest_sha256`. Каталог размещения остаётся `<commit>-<payload-sha256>`, повторный вход — прежним.
- Сборка детерминирована: payload детерминирован, шаблон берётся из коммита, base64 и заголовок фиксированы; две сборки `--kind installer` из одного коммита побайтово равны.

Поведение установщика:

- Запуск self-extracting `install.sh` без селектора версии использует встроенный payload своей версии (проверяет встроенный SHA-256, `commit`/`tree`/`release` и перечень файлов) и не обращается к сети за payload.
- Шаблон без payload (файл из репозитория или из размещённого комплекта) и явный `--installer-version stable` выбирают последний stable Release через GitHub API и скачивают его `install.sh` и `install.sh.sha256`.
- Явный `--installer-version vX.Y.Z` или `--installer-dev-commit SHA40` скачивает `install.sh` и `install.sh.sha256` выбранного Release, проверяет SHA-256 файла и происхождение из sidecar, затем извлекает и проверяет payload.
- Legacy-выпуском считается любой Release без ассета `install.sh.sha256` (например, `v0.4.2` и ранее): для него сохраняется прежняя схема выбора runtime-архива и его sidecar, чтобы точный выбор опубликованной версии не сломался.
- `source-архив` остаётся выходом `prepare_release.py --kind source`, но в Release не публикуется; на странице Release GitHub сам показывает автоматические `Source code (tar.gz)` и `(zip)` по тегу — они не загружаемые ассеты и workflow их не трогает.

### 4. `verify_distribution.py` проверяет `install.sh`

Добавляется режим `--installer install.sh`: инструмент читает sidecar `install.sh.sha256`, сверяет SHA-256 файла, разбирает встроенный payload, сверяет его SHA-256 и заголовок с sidecar и манифестом и применяет ту же проверку 12 ячеек, что и для tar.gz. В отчёт `install.sh.acceptance.json` дополнительно записывается `installer_sha256`; `runtime_archive_sha256` и `runtime_manifest_sha256` относятся к встроенному payload и совпадают с `environment.product` ячеек. Режим `--archive` для tar.gz сохраняется для внутреннего payload и обратной совместимости.

### 5. Переиспользование cell-action с входами артефактов

`.github/actions/podman-acceptance-cell/action.yml` получает два необязательных входа:

- `runtime-artifact` (по умолчанию `installer-runtime-${{ github.run_id }}`) — имя артефакта с runtime-payload;
- `installer-artifact` (по умолчанию пусто) — имя артефакта с собранным self-extracting `install.sh` и sidecar.

PR-workflow не меняется; release-workflow передаёт `runtime-artifact: release-runtime-${{ github.run_id }}`, `installer-artifact: release-installer-${{ github.run_id }}` и свой `artifact-prefix` (`release-aio-`, `release-multi-node-`, `release-panel-only-`).

Когда `installer-artifact` задан, action скачивает его, кладёт путь к `install.sh` в переменную окружения (`GOWAVE_RELEASE_INSTALLER`) и передаёт её хосту, запускающему набор. Ячейки aio (все четыре дистрибутива) исполняют собранный self-extracting `install.sh` в `DIST-BOOTSTRAP`: `distribution_cases.case_bootstrap` монтирует файл в одноразовый контейнер и просит `distribution_bootstrap_probe.py`:

- запустить `bash install.sh -- status` без селектора версии с заблокированной сетью (HTTPS-прокси на закрытый порт) и убедиться, что встроенный payload проверен и размещён в `/opt/gowave-auto-nginx-dist/releases/<commit>-<payload-sha256>`, `current` указывает туда, а продукт исполнен (код возврата совпал с прямым запуском `gowave-auto.sh status`);
- запустить копию с изменённым одним байтом payload и убедиться, что она отвергнута до размещения и `current` не изменился.

Матрица ячеек по-прежнему получает runtime-payload tar.gz как внутренний артефакт CI: он не публикуется в Release, но остаётся точными байтами, встроенными в `install.sh`; `DIST-RUNTIME`/`DIST-RUNTIME-REFUSED` измеряют именно их.

Имена артефактов строятся по `github.run_id` без `run_attempt` — как в существующем workflow. Это же снимает известную поломку частичного rerun: перезапуск упавшей ячейки снова находит артефакт сборки того же запуска.

### 6. Задания workflow выпуска

`release.yml` объявляет `permissions: contents: read` на уровне workflow; `contents: write` получает только job `verify-and-draft`. Токен — встроенный `GITHUB_TOKEN` (`GH_TOKEN: ${{ github.token }}`); `secrets.` и `vars.` не используются.

1. `validate-and-build` (`timeout-minutes: 20`): проверка тега (semver, достижимость из `main HEAD`, версия новее прочих тегов); `prepare_release.py vX.Y.Z <sha> out --kind runtime` дважды в разные каталоги и `cmp` байтов архивов и sidecar; `prepare_release.py vX.Y.Z <sha> out --kind installer` дважды в разные каталоги и `cmp` байтов `install.sh` и sidecar; загрузка артефактов `release-runtime-<run_id>` и `release-installer-<run_id>`.
2. `base-images` (`timeout-minutes: 25`, параллельно с `validate-and-build`): тот же прогрев кэша, что в `podman-acceptance.yml` — checkout, `setup-python`, установка rootful Podman и PyYAML, `actions/cache@v4` с ключом `gowave-base-images-${{ hashFiles('tests/cases/images.lock.yaml') }}`, при промахе `sudo python3 -m tools.podman_e2e.image_cache --save /tmp/gowave-base-images`. Без него первый релиз на холодном кэше или после смены `images.lock.yaml` даёт одновременный pull образа двенадцатью ячейками и `toomanyrequests`.
3. Три матрицы `aio`/`multi-node`/`panel-only` × 4 дистрибутива (`needs: [validate-and-build, base-images]`), как в `podman-acceptance.yml`: те же `runs-on`, таймауты (75/120/75 минут); `require-group: recovery` передаётся только для `aio` и `multi-node` (у `panel-only` группы `recovery` нет, `groups.required_ids` бросит `ValueError`); каждая ячейка получает `runtime-artifact: release-runtime-${{ github.run_id }}` и `installer-artifact: release-installer-${{ github.run_id }}`.
4. `verify-and-draft` (`needs` все матрицы, `permissions: contents: write`, `timeout-minutes: 20`): checkout, `actions/setup-python@v6` (3.12) и `python3 -m pip install --disable-pip-version-check PyYAML` (как в recovery-job'ах `podman-acceptance.yml`), скачивает `install.sh` с sidecar и все 12 артефактов ячеек в отдельные каталоги, запускает `python3 tools/verify_distribution.py --installer install.sh --results <каталог>`; ненулевой код останавливает выпуск. При `PASS` рядом появляется `install.sh.acceptance.json`. Затем создаётся черновик: `gh release create "$TAG" --draft --title "$TAG — ..." --notes-file ...` и `gh release upload` только с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`. Source- и runtime-архивы в черновик не загружаются. Workflow не содержит команды публикации (`--draft=false` / `gh release edit`).

В `verify-and-draft` тело черновика генерируется из фактов: commit, tree, SHA-256 `install.sh`, SHA-256 payload, сумма манифеста, вердикт приёмки и список ассетов; описание можно поправить в черновике до публикации.

### 7. Контрактные тесты обновляются точечно

- `tests/test_release_artifacts.py`: отказ semver-сборки с коммита не из `main`, отказ тега не новее прочих, разрешение `installer-dev-<sha>` с любого коммита; сборка с собственным тегом `vX.Y.Z`, уже существующим в репозитории, проходит, а с существующим более новым тегом — отвергается; расхождение локального и remote `main` даёт отказ; сборка `--kind installer` детерминирована, извлечённый payload побайтово равен `--kind runtime`, sidecar называет commit/tree/kind installer/release.
- `tests/test_distribution_verification.py`: `--installer` извлекает payload, сверяет sidecar и встроенный digest, пишет `install.sh.acceptance.json` с `installer_sha256`; повреждённый файл или несовпавший заголовок отвергаются.
- `tests/test_distribution_bootstrap.py`: фикстуры Release собирают self-extracting `install.sh` и sidecar; проверяются запуск без селектора на встроенном payload, выбор версии через скачивание `install.sh`, legacy-релиз без `install.sh.sha256` с runtime-архивом и отказ на повреждённом payload.
- `tests/test_ci_isolation.py`: `contents: write` на уровне workflow не разрешён никому; ровно один job (`release.yml` → `verify-and-draft`) может иметь job-level `contents: write`; запреты на `secrets.`, `vars.`, удалённые программы, `run_live_vps` и `schedule` остаются для всех.
- `tests/test_ci_workflows.py`: `push` разрешён `podman-acceptance.yml` (ветка `develop`) и `release.yml` (теги `v*.*.*`); для `release.yml` `cancel-in-progress` обязан быть `false`; `test_cells_download_one_shared_runtime_candidate` сверяет имя загрузки с дефолтом входа `runtime-artifact` (а не буквально с именем скачивания); `release.yml` содержит job `base-images` и `needs` матриц на него, вызывает `verify_distribution.py --installer`, ставит PyYAML в `verify-and-draft`, загружает только `install.sh`, sidecar и `acceptance.json` и не публикует Release.
- `tests/test_readme.py`: ожидаемый блок Quick Start ссылается на `releases/latest/download/install.sh`; README не содержит `releases/download/v<число>`; раздел про `develop` присутствует в обоих языках.

### 8. README и `docs/DISTRIBUTION.md`

Quick Start и повторяющий его блок раздела 6 в обоих README используют `https://github.com/satanmaker/gowave-auto-nginx/releases/latest/download/install.sh`; текст «загрузчик из v0.4.1» заменяется на «загрузчик последнего стабильного выпуска». Отдельным абзацем в разделе установки (и в `docs/DISTRIBUTION.md`) документируется запуск из `develop`: `git clone --branch develop https://github.com/satanmaker/gowave-auto-nginx.git`, затем `sudo bash gowave-auto.sh` из checkout, с предупреждением, что это ещё не выпущенные изменения без гарантий стабильного выпуска. `docs/DISTRIBUTION.md`: активная ссылка на загрузчик заменяется на `releases/latest/download/install.sh` (версия в активной инструкции не фигурирует), описывается новый порядок выпуска через тег и workflow, единственный загружаемый ассет `install.sh` со встроенным payload и то, что автоматический `Source code (tar.gz)` GitHub остаётся; исторические записи о прошлых выпусках сохраняются.

## Risks / Trade-offs

- [Только `verify-and-draft` имеет `contents: write`] → Остальные задания получают read-токен; доступ к записи ограничен триггером по тегу `v*.*.*`, отсутствием `secrets.`/`vars.` и изоляционными тестами; команды публикации в workflow нет, только создание черновика.
- [Размер `install.sh` около 0,8 МБ вместо 17 КБ] → Пользователь по-прежнему скачивает и запускает один файл; runtime-payload внутри сжат и проверяется до распаковки; sidecar `install.sh.sha256` позволяет проверить файл целиком.
- [Legacy-выпуски без `install.sh.sha256`] → Legacy определяется по отсутствию ассета `install.sh.sha256` (v0.4.2 и ранее); для них сохраняется прежний путь выбора runtime-архива и его sidecar.
- [Релизная матрица дублирует PR-матрицу по объёму] → PR-матрица доказывает код на кандидате `installer-dev-<sha>`, релизная — точные публикуемые байты payload `vX.Y.Z` и обёртку self-extracting `install.sh` в aio-ячейках; вторая выполняется один раз автоматически в CI (~30 мин на 12 раннерах), без локального пула `/24`.
- [Повторный запуск после движения `main`] → Тег, чей коммит стал предком `main HEAD`, повторно проходит проверку достижимости; правило «строго новее прочих тегов» не даёт выпустить старую версию заново.
- [Черновик остаётся неопубликованным, если забыть нажать Publish] → Это осознанное свойство: публикация требует отдельного действия сопровождающего; незавершённый черновик виден в Releases.
- [Тег поставлен на коммит невлитой ветки или забыт fetch `main`] → Проверка в workflow и в `prepare_release.py` отказывает до сборки и называет оба SHA.
- [Существующие workflow-тесты ожидают строгий read-only] → Они обновляются этим же change'ом и фиксируют исключение явно, а не ослабляют проверку целиком.

## Migration Plan

1. Изменения вносятся одним PR в `develop` (squash) и промотируются в `main` merge-коммитом, как обычно.
2. `v0.4.2` уже опубликован по прежней процедуре (его ассеты — tar.gz, `install.sh` без sidecar); новый конвейер применяется к следующему тегу `vX.Y.Z`.
3. Откат — revert PR: ручная процедура из `docs/DISTRIBUTION.md` и прежний `prepare_release.py` без проверки `main` восстанавливаются; уже созданные черновики не затрагиваются.
