# Tasks

## 1. Сборка стабильного релиза только из main

- [ ] 1.1 В `tools/prepare_release.py` для semver `release_id` (`vX.Y.Z`) требовать совпадения запрошенного коммита с вершиной `main` (`refs/heads/main`, иначе `refs/remotes/origin/main`) и отказывать с обоими SHA, если вершина не найдена или не совпадает; `installer-dev-<commit>` пропускает проверку. Проверка: `python3 -m unittest tests.test_release_artifacts -v` — тесты на отказ с коммита develop и с более старого main, на сборку dev-кандидата с develop.
- [ ] 1.2 Там же для semver `release_id` отказывать, если версия не строго больше всех существующих тегов `v*.*.*` (числовое сравнение major/minor/patch), называя максимальный существующий тег. Проверка: unit-тест в `tests/test_release_artifacts.py` на равную/меньшую и на новую версию.
- [ ] 1.3 Обновить существующие фикстуры `tests/test_release_artifacts.py`, собирающие semver-архив, чтобы коммит был вершиной `main` в тестовом репозитории, и прогнать класс целиком. Проверка: `python3 -m unittest tests.test_release_artifacts -v` возвращает 0.

## 2. Workflow выпуска в GitHub Actions

- [ ] 2.1 Добавить в `.github/actions/podman-acceptance-cell/action.yml` необязательный вход `runtime-artifact` (по умолчанию `installer-runtime-${{ github.run_id }}`) и использовать его в шаге скачивания артефакта. Проверка: `python3 -m unittest tests.test_ci_workflows tests.test_ci_isolation -v` остаются зелёными для `podman-acceptance.yml`.
- [ ] 2.2 Создать `.github/workflows/release.yml`: триггер `push: tags: ['v*.*.*']`; `concurrency` по тегу с `cancel-in-progress: false`; `permissions: contents: write`; задания `validate-and-build` (проверка semver, тег == `main HEAD`, версия новее прошлых тегов; сборка source и дважды runtime с `cmp` байтов и sidecar; загрузка артефактов), три матрицы 12 ячеек через cell-action с `runtime-artifact`, `verify-and-draft` (`verify_distribution.py`, затем `gh release create --draft` и загрузка runtime-архива, sidecar, `acceptance.json`, source-архива, его sidecar и `install.sh` из коммита, без публикующих команд). Проверка: YAML парсится, у каждого job положительный `timeout-minutes`, в workflow есть `verify_distribution.py` и `--draft`, нет `--draft=false` и `gh release edit`.
- [ ] 2.3 Обновить `tests/test_ci_isolation.py`: `contents: write` разрешён ровно одному `release.yml`, запреты на `secrets.`, `vars.`, удалённые программы, `run_live_vps` и `schedule` остаются для всех workflow. Проверка: `python3 -m unittest tests.test_ci_isolation -v`.
- [ ] 2.4 Обновить `tests/test_ci_workflows.py`: разрешить `release.yml` push по тегам `v*.*.*` и `cancel-in-progress: false`; добавить проверки, что `release.yml` вызывает `verify_distribution.py`, создаёт только черновик и не публикует Release. Проверка: `python3 -m unittest tests.test_ci_workflows -v`.

## 3. README и документация выпуска

- [ ] 3.1 В `README.md` и `README.ru.md` заменить в Quick Start и в повторяющем его блоке раздела установки URL загрузчика на `https://github.com/satanmaker/gowave-auto-nginx/releases/latest/download/install.sh` и убрать упоминание закреплённой версии. Проверка: `python3 -m unittest tests.test_readme -v` после обновления теста из 3.3.
- [ ] 3.2 В обоих README добавить абзац о запуске ещё не выпущенного установщика из ветки `develop` (`git clone --branch develop …`, запуск `gowave-auto.sh` из checkout, предупреждение о нестабильности); в `docs/DISTRIBUTION.md` описать порядок выпуска через тег и workflow, сохранив ручную публикацию и исторические записи. Проверка: раздел про `develop` есть в обоих README, `docs/DISTRIBUTION.md` называет тег, workflow и ручной Publish.
- [ ] 3.3 Обновить `tests/test_readme.py`: ожидаемый блок Quick Start с `releases/latest/download/install.sh`; проверка отсутствия `releases/download/v<число>` в README; проверка наличия раздела про `develop` в обоих языках. Проверка: `python3 -m unittest tests.test_readme -v`.

## 4. Интеграционная проверка

- [ ] 4.1 Прогнать `python3 tests/run_ci.py --suite nonroot` и убедиться, что все затронутые классы (`test_release_artifacts`, `test_ci_isolation`, `test_ci_workflows`, `test_readme`) и остальные тесты набора проходят. Проверка: код 0.
- [ ] 4.2 Прогнать `openspec validate --all --strict` и `python3 tests/run_ci.py --check-completeness`. Проверка: обе команды возвращают 0.
- [ ] 4.3 Проверить `python3 -m tools.test_map check` и `python3 -m tools.podman_e2e.gate --check`; при необходимости перегенерировать `docs/TEST_MAP.md`. Проверка: обе команды возвращают 0.

## Workflow follow-up

- После слияния PR в `develop` и промоции в `main` следующий выпуск проверяется новым workflow: тег `vX.Y.Z` на `main HEAD`, зелёные 12 ячеек и `verify_distribution.py`, черновик Release.
- Публикация черновика остаётся ручной после скачивания и сверки SHA-256 ассетов.
