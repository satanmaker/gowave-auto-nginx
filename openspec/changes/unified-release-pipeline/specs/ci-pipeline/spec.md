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
