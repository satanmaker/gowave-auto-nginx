# Spec Delta

## ADDED Requirements

### Requirement: Release workflow is tag-triggered and the only writer

Workflow выпуска SHALL запускаться по push тега `v*.*.*` (MAY — по `workflow_dispatch`), иметь свой `concurrency` с `cancel-in-progress: false` и положительные `timeout-minutes`. `permissions` на уровне workflow MUST оставаться `contents: read`; `contents: write` MAY быть объявлен только на job `verify-and-draft`. Он SHALL использовать только встроенный `GITHUB_TOKEN` и MUST NOT содержать `secrets.` или `vars.`.

#### Scenario: Tag push starts the release workflow

- **WHEN** тег `vX.Y.Z` отправлен в репозиторий
- **THEN** запускается workflow выпуска с группой concurrency по тегу и `cancel-in-progress: false`

#### Scenario: Only the draft job can write

- **WHEN** permissions всех workflow и их job'ов проверяются контрактным тестом
- **THEN** на уровне workflow `contents: write` не имеет ни один workflow, а job-level `contents: write` есть ровно у одного job — `release.yml` → `verify-and-draft`

#### Scenario: Release workflow stays secret-free

- **WHEN** workflow выпуска проверяется изоляционным тестом
- **THEN** он не ссылается на `secrets.` или `vars.` и не запускает удалённые команды или live-VPS

#### Scenario: Feature branch pushes still start nothing

- **WHEN** выполняется push в feature-ветку
- **THEN** ни один workflow не запускается; push в `develop` по-прежнему запускает только приёмочный workflow

### Requirement: Release workflow builds and verifies the self-extracting installer

Workflow выпуска SHALL собирать runtime-payload и `install.sh` дважды, сравнивать байты и sidecar, прогревать кэш базовых образов до матриц, запускать `verify_distribution.py --installer install.sh --results ...` с установленным PyYAML и создавать черновик только с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`.

#### Scenario: Repeat installer build matches

- **WHEN** `install.sh` собирается дважды из коммита тега
- **THEN** байты `install.sh` и его sidecar совпадают, а расхождение останавливает выпуск

#### Scenario: Base images are cached before the matrix

- **WHEN** матрицы 12 ячеек стартуют
- **THEN** job `base-images` уже прогнал `image_cache --save` в кэш с ключом по `tests/cases/images.lock.yaml`, и матрицы зависят от него через `needs`

#### Scenario: Matrix cells receive the release installer

- **WHEN** ячейка матрицы запускается
- **THEN** она получает `runtime-artifact` и `installer-artifact` релизного запуска; `require-group: recovery` передаётся только ячейкам `aio` и `multi-node`

#### Scenario: Verification uses the installer

- **WHEN** все 12 ячеек завершились
- **THEN** `verify-and-draft` ставит PyYAML, запускает `verify_distribution.py --installer install.sh` и получает `install.sh.acceptance.json` до создания черновика

#### Scenario: Draft carries no tar.gz assets

- **WHEN** черновик Release создан
- **THEN** в нём загружены только `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`, а workflow не содержит команд публикации
