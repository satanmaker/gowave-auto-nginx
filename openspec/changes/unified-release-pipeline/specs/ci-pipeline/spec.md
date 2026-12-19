# Spec Delta

## ADDED Requirements

### Requirement: Release workflow is tag-triggered and the only writer

Workflow выпуска SHALL запускаться по push тега `v*.*.*` (MAY — по `workflow_dispatch`), иметь свой `concurrency` с `cancel-in-progress: false`, положительные `timeout-minutes` и `permissions: contents: write` только для черновика. Он SHALL использовать только встроенный `GITHUB_TOKEN` и MUST NOT содержать `secrets.` или `vars.`; остальные workflow MUST оставаться с `contents: read`.

#### Scenario: Tag push starts the release workflow

- **WHEN** тег `vX.Y.Z` отправлен в репозиторий
- **THEN** запускается workflow выпуска с группой concurrency по тегу и `cancel-in-progress: false`

#### Scenario: Only the release workflow can write

- **WHEN** permissions всех workflow проверяются контрактным тестом
- **THEN** только `release.yml` имеет `contents: write`, остальные остаются `contents: read`

#### Scenario: Release workflow stays secret-free

- **WHEN** workflow выпуска проверяется изоляционным тестом
- **THEN** он не ссылается на `secrets.` или `vars.` и не запускает удалённые команды или live-VPS

#### Scenario: Feature branch pushes still start nothing

- **WHEN** выполняется push в feature-ветку
- **THEN** ни один workflow не запускается; push в `develop` по-прежнему запускает только приёмочный workflow

### Requirement: Release workflow builds and verifies the self-extracting installer

Workflow выпуска SHALL собирать runtime-payload дважды и self-extracting `install.sh` дважды, сравнивать байты и sidecar обеих сборок, запускать `verify_distribution.py --installer install.sh --results ...` и создавать черновик только с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`.

#### Scenario: Repeat installer build matches

- **WHEN** `install.sh` собирается дважды из `main HEAD`
- **THEN** байты `install.sh` и его sidecar совпадают, а расхождение останавливает выпуск

#### Scenario: Verification uses the installer

- **WHEN** все 12 ячеек завершились
- **THEN** workflow запускает `verify_distribution.py --installer install.sh` и получает `install.sh.acceptance.json` до создания черновика

#### Scenario: Draft carries no tar.gz assets

- **WHEN** черновик Release создан
- **THEN** в нём загружены только `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`, а workflow не содержит команд публикации
