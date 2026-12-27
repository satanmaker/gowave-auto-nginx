# Spec Delta

## ADDED Requirements

### Requirement: Release workflow is tag-triggered and the only writer

Workflow выпуска SHALL запускаться по push тега `v*.*.*` (MAY — по `workflow_dispatch`), иметь свой `concurrency` с `cancel-in-progress: false` и положительные `timeout-minutes`. `permissions` на уровне workflow MUST оставаться `contents: read`; `contents: write` MAY быть объявлен только на job `verify-and-draft`. Он SHALL использовать только встроенный `GITHUB_TOKEN` и MUST NOT содержать `secrets.` или `vars.`.

#### Scenario: Tag push starts the release workflow

- **WHEN** тег `vX.Y.Z` отправлен в репозиторий
- **THEN** запускается workflow выпуска с группой concurrency по тегу и `cancel-in-progress: false`

#### Scenario: Only the draft job can write

- **WHEN** permissions всех workflow и их job'ов проверяются аудитом `python3 -m tools.ci_audit --self-check`
- **THEN** на уровне workflow `contents: write` не имеет ни один workflow, а job-level `contents: write` есть ровно у одного job — `release.yml` → `verify-and-draft`

#### Scenario: Release workflow stays secret-free

- **WHEN** workflow выпуска проверяется аудитом `tools.ci_audit`
- **THEN** он не ссылается на `secrets.` или `vars.` и не запускает удалённые команды или live-VPS

#### Scenario: Feature branch pushes still start nothing

- **WHEN** выполняется push в feature-ветку
- **THEN** ни один workflow не запускается; push в `develop` по-прежнему запускает только приёмочный workflow

### Requirement: Release workflow builds and verifies the self-extracting installer

Workflow выпуска SHALL дважды собирать `install.sh` со встроенным комплектом, сравнивать скрипты и файлы сумм, передавать только одну совпавшую пару, прогревать кэш базовых образов до матриц, запускать `verify_distribution.py --installer install.sh --results ...` с установленным PyYAML и создавать черновик только с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`.

#### Scenario: Repeat installer build matches

- **WHEN** `install.sh` собирается дважды из коммита тега
- **THEN** байты `install.sh` и его sidecar совпадают, а расхождение останавливает выпуск

#### Scenario: Base images are cached before the matrix

- **WHEN** матрицы 12 ячеек стартуют
- **THEN** job `base-images` уже прогнал `image_cache --save` в кэш с ключом по `tests/cases/images.lock.yaml`, и матрицы зависят от него через `needs`

#### Scenario: Matrix cells receive the release installer

- **WHEN** запускается ячейка приёмки PR, `develop` или выпуска
- **THEN** единственный вход поставки — `installer-artifact` с `install.sh` и `install.sh.sha256`, без сборки и передачи отдельных архивов; `require-group: recovery` передаётся только ячейкам `aio` и `multi-node`
- **AND** отсутствие файла или несовпадение суммы останавливает запуск без перехода к исходному дереву

#### Scenario: An installer cannot be substituted between jobs

- **WHEN** содержимое скрипта отличается от проверенного хотя бы одним байтом, даже при неизменном вложении
- **THEN** сверка `installer_sha256` каждой ячейки с фактическим скриптом блокирует создание черновика

#### Scenario: Verification uses the installer

- **WHEN** все 12 ячеек завершились
- **THEN** `verify-and-draft` ставит PyYAML, запускает `verify_distribution.py --installer install.sh` и получает `install.sh.acceptance.json` до создания черновика

#### Scenario: Installer reaches the privileged runner

- **WHEN** action скачала `installer-artifact`
- **THEN** в обоих вариантах запуска набора, с группой и без неё, абсолютный путь `GOWAVE_RELEASE_INSTALLER` передаётся через `sudo env` вместе с контекстом запуска

#### Scenario: Draft carries no tar.gz assets

- **WHEN** черновик Release создан
- **THEN** в нём загружены только `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`, а workflow не содержит команд публикации

### Requirement: Release evidence belongs to one complete attempt

Выпуск SHALL использовать сборку и 12 независимых результатов `result/v2` только текущих `github.run_id` и `github.run_attempt`. Каждая ячейка SHALL сохранять отдельный `expected-execution.json`, составленный до выполнения. Итоговая проверка MUST заново сверить каждую пару с каталогом, установщиком, его вложением и контекстом текущей попытки. Переиспользовать сборки, планы или результаты других попыток MUST NOT.

#### Scenario: Each cell is independently verified

- **WHEN** завершились 12 ячеек одной попытки
- **THEN** каждая проверена через `tools.podman_e2e.trace --verify-run`, а `verify-and-draft` независимо сверяет все 12 пар `result.json` и `expected-execution.json` с текущими `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT` и `GOWAVE_E2E_CAMPAIGN_ID`

#### Scenario: A partial rerun cannot reuse previous evidence

- **WHEN** повторены только упавшие задания либо при совпадающем SHA подложен результат или план иной попытки
- **THEN** имена сборок и комплектов включают `run_id` и `run_attempt`, недостающие файлы не берутся из прежней попытки, черновик не создаётся
- **AND** для выпуска требуется новая полная сборка и все 12 ячеек одной попытки
