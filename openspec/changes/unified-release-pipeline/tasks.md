# Tasks

## 1. Сборка стабильного релиза только из main

- [ ] 1.1 В `tools/prepare_release.py` для semver `release_id` (`vX.Y.Z`) требовать совпадения запрошенного коммита с вершиной `main` (`refs/heads/main`, иначе `refs/remotes/origin/main`) и отказывать с обоими SHA, если вершина не найдена или не совпадает; `installer-dev-<commit>` пропускает проверку. Проверка: `python3 -m unittest tests.test_release_artifacts -v` — тесты на отказ с коммита develop и с более старого main, на сборку dev-кандидата с develop.
- [ ] 1.2 Там же для semver `release_id` отказывать, если версия не строго больше всех существующих тегов `v*.*.*` (числовое сравнение major/minor/patch), называя максимальный существующий тег. Проверка: unit-тест в `tests/test_release_artifacts.py` на равную/меньшую и на новую версию.
- [ ] 1.3 Обновить существующие фикстуры `tests/test_release_artifacts.py`, собирающие semver-архив, чтобы коммит был вершиной `main` в тестовом репозитории, и прогнать класс целиком. Проверка: `python3 -m unittest tests.test_release_artifacts -v` возвращает 0.
- [ ] 1.4 Добавить в `tools/prepare_release.py` вид `--kind installer`: собрать runtime-payload тем же кодом, что `--kind runtime`, встроить его в шаблон `install.sh` из коммита блоком `# __GOWAVE_PAYLOAD_BEGIN__` … `# __GOWAVE_PAYLOAD_END__` (заголовок `release`, `commit`, `tree`, `digest`, base64-строки с префиксом `# `) и записать `install.sh` и `install.sh.sha256` (`kind installer`, commit, tree, release). Проверка: unit-тесты в `tests/test_release_artifacts.py` — две сборки побайтово равны, извлечённый payload равен `--kind runtime`, sidecar и заголовок согласованы, перезапись другими байтами отвергается.

## 2. Самодостаточный install.sh и верификация

- [ ] 2.1 Обновить шаблон `install.sh`: читать собственный файл по `$0` и разбирать встроенный payload (проверять SHA-256, `release`, `commit`, `tree` и перечень файлов до размещения); без селектора версии использовать встроенный payload, а шаблон без payload или явный `--installer-version stable` направлять на последний stable Release; при `--installer-version vX.Y.Z` и `--installer-dev-commit SHA40` скачивать `install.sh` и `install.sh.sha256` выбранного Release; для старых выпусков без `install.sh.sha256` сохранить прежний путь runtime-архива; обновить `--help`. Проверка: `bash -n install.sh`, `python3 -m unittest tests.test_distribution_bootstrap -v`.
- [ ] 2.2 Обновить фикстуры и изолированные тесты `tests/test_distribution_bootstrap.py`: фейковый Release содержит self-extracting `install.sh` и sidecar; проверяются запуск встроенного payload без сети, скачивание выбранной версии, legacy-релиз с runtime-архивом и отказ на повреждённом payload. Проверка: `python3 -m unittest tests.test_distribution_bootstrap -v` возвращает 0.
- [ ] 2.3 Добавить в `tools/verify_distribution.py` режим `--installer install.sh`: проверить sidecar `install.sh.sha256`, SHA-256 файла, встроенный payload и заголовок, затем применить существующую проверку 12 ячеек и записать `install.sh.acceptance.json` с `installer_sha256`; режим `--archive` для tar.gz сохранить. Проверка: `python3 -m unittest tests.test_distribution_verification -v`.

## 3. Workflow выпуска в GitHub Actions

- [ ] 3.1 Добавить в `.github/actions/podman-acceptance-cell/action.yml` необязательный вход `runtime-artifact` (по умолчанию `installer-runtime-${{ github.run_id }}`) и использовать его в шаге скачивания артефакта. Проверка: `python3 -m unittest tests.test_ci_workflows tests.test_ci_isolation -v` остаются зелёными для `podman-acceptance.yml`.
- [ ] 3.2 Создать `.github/workflows/release.yml`: триггер `push: tags: ['v*.*.*']`; `concurrency` по тегу с `cancel-in-progress: false`; `permissions: contents: write`; задания `validate-and-build` (проверка semver, тег == `main HEAD`, версия новее прошлых тегов; сборка runtime-payload дважды и `install.sh` дважды с `cmp` байтов и sidecar; загрузка артефактов `release-runtime-<run_id>` и `release-installer-<run_id>`), три матрицы 12 ячеек через cell-action с `runtime-artifact: release-runtime-<run_id>`, `verify-and-draft` (`verify_distribution.py --installer install.sh`, затем `gh release create --draft` и загрузка только `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`, без source/runtime-архивов и без публикующих команд). Проверка: YAML парсится, у каждого job положительный `timeout-minutes`, в workflow есть `verify_distribution.py --installer` и `--draft`, нет `--draft=false`, `gh release edit`, `source`- и `runtime`-архивов в шаге загрузки.
- [ ] 3.3 Обновить `tests/test_ci_isolation.py`: `contents: write` разрешён ровно одному `release.yml`; запреты на `secrets.`, `vars.`, удалённые программы, `run_live_vps` и `schedule` остаются для всех workflow. Проверка: `python3 -m unittest tests.test_ci_isolation -v`.
- [ ] 3.4 Обновить `tests/test_ci_workflows.py`: разрешить `release.yml` push по тегам `v*.*.*` и `cancel-in-progress: false`; добавить проверки, что `release.yml` вызывает `verify_distribution.py --installer`, загружает только `install.sh`, sidecar и `acceptance.json`, создаёт только черновик и не публикует Release. Проверка: `python3 -m unittest tests.test_ci_workflows -v`.

## 4. README и документация выпуска

- [ ] 4.1 В `README.md` и `README.ru.md` заменить в Quick Start и в повторяющем его блоке раздела установки URL загрузчика на `https://github.com/satanmaker/gowave-auto-nginx/releases/latest/download/install.sh` и убрать упоминание закреплённой версии. Проверка: `python3 -m unittest tests.test_readme -v` после обновления теста из 4.3.
- [ ] 4.2 В обоих README добавить абзац о запуске ещё не выпущенного установщика из ветки `develop` (`git clone --branch develop …`, запуск `gowave-auto.sh` из checkout, предупреждение о нестабильности); в `docs/DISTRIBUTION.md` описать порядок выпуска через тег и workflow, единый ассет `install.sh` со встроенным payload, отсутствие tar.gz и source-архива в Release (исходники GitHub отдаёт по тегу), сохранив ручную публикацию и исторические записи. Проверка: раздел про `develop` есть в обоих README, `docs/DISTRIBUTION.md` называет тег, workflow, `install.sh` и ручной Publish.
- [ ] 4.3 Обновить `tests/test_readme.py`: ожидаемый блок Quick Start с `releases/latest/download/install.sh`; проверка отсутствия `releases/download/v<число>` в README; проверка наличия раздела про `develop` в обоих языках. Проверка: `python3 -m unittest tests.test_readme -v`.

## 5. Интеграционная проверка

- [ ] 5.1 Прогнать `python3 tests/run_ci.py --suite nonroot` и убедиться, что все затронутые классы (`test_release_artifacts`, `test_distribution_verification`, `test_distribution_bootstrap`, `test_ci_isolation`, `test_ci_workflows`, `test_readme`) и остальные тесты набора проходят. Проверка: код 0.
- [ ] 5.2 Прогнать `openspec validate --all --strict` и `python3 tests/run_ci.py --check-completeness`. Проверка: обе команды возвращают 0.
- [ ] 5.3 Проверить `python3 -m tools.test_map check` и `python3 -m tools.podman_e2e.gate --check`; при необходимости перегенерировать `docs/TEST_MAP.md`. Проверка: обе команды возвращают 0.

## Workflow follow-up

- После слияния PR в `develop` и промоции в `main` следующий выпуск проверяется новым workflow: тег `vX.Y.Z` на `main HEAD`, зелёные 12 ячеек и `verify_distribution.py --installer`, черновик Release с единственным `install.sh`.
- Публикация черновика остаётся ручной после скачивания и сверки SHA-256 ассетов.
