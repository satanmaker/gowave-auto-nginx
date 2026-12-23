# Spec Delta

## MODIFIED Requirements

### Requirement: Release archive is built from a named clean commit

Сборщик SHALL отклонять грязное дерево и записывать commit и tree в sidecar. Публикуемый `install.sh` SHALL содержать runtime-payload этого коммита, без публикации tar.gz. Новый стабильный выпуск SHALL собираться только по тегу на merge-коммите `develop` → `main` на вершине `main`; предок допустим только при подтверждённом повторе того же выпуска. При отказе назвать оба SHA. `installer-dev-<commit>` MAY собираться из любого коммита.

#### Scenario: A dirty tree is refused

- **GIVEN** a working tree with an uncommitted modification
- **WHEN** the release tool runs
- **THEN** it exits non-zero, names the modified paths, and writes no archive or installer

#### Scenario: The artifact names its commit

- **GIVEN** a clean tree at commit `abc1234`
- **WHEN** the source archive is built
- **THEN** the artifact name and its sidecar record `abc1234` and the tree identity, and the archive contents equal `git archive abc1234`

#### Scenario: The installer embeds the runtime payload

- **GIVEN** a clean tree at commit `abc1234`
- **WHEN** the self-extracting installer is built
- **THEN** the sidecar `install.sh.sha256` records `abc1234`, the tree identity, kind `installer` and the release identifier
- **AND** the payload extracted from `install.sh` is byte-identical to the runtime tar.gz archive built from that commit

#### Scenario: Stable release from a non-main commit is refused

- **GIVEN** a clean commit that is neither the tip of `main` nor its ancestor
- **WHEN** the release tool is asked for a runtime, source or installer artifact with a semantic version identifier
- **THEN** it exits non-zero, names the requested commit and the `main` tip, and writes no artifact

#### Scenario: Diverged local main is refused

- **GIVEN** local `main` and `origin/main` exist and point at different commits
- **WHEN** the release tool resolves the `main` tip for a semantic version build
- **THEN** it exits non-zero naming both commits

#### Scenario: Development candidate is not tied to main

- **GIVEN** a clean commit on `develop`
- **WHEN** the runtime or installer candidate is built with `installer-dev-<commit>`
- **THEN** the artifact is produced and records that commit and its tree

### Requirement: Publication preserves immutable installer identities

Stable self-extracting `install.sh` SHALL публиковаться как asset обычного versioned Release, dev installer — точного prerelease `installer-dev-<full-SHA>`. Опубликованные байты MUST не заменяться. Приёмка и SHA-256 SHALL относиться к runtime-payload, встроенному в `install.sh`. Source- и runtime-архивы tar.gz MUST NOT быть ассетами Release. Публикация MUST оставаться явным ручным действием сопровождающего.

#### Scenario: Stable publication

- **WHEN** сопровождающий публикует self-extracting `install.sh` для stable-тега
- **THEN** доступны `install.sh`, его sidecar `install.sh.sha256` и `install.sh.acceptance.json` с совпадающими commit, tree, суммой установщика и суммой встроенного payload

#### Scenario: Development publication

- **WHEN** публикуется dev-сборка
- **THEN** prerelease содержит полный SHA в идентификаторе и манифесте и не становится latest stable

#### Scenario: No remote side effects from building

- **WHEN** локальная сборка, PR-матрица или обычный CI завершились успешно без тега выпуска
- **THEN** они не создают Release, не двигают tag, не загружают assets и не меняют права репозитория автоматически

#### Scenario: Tag push produces only a draft release

- **WHEN** workflow выпуска по тегу `vX.Y.Z` на линии `main` завершил сборку, приёмку и проверку
- **THEN** создаётся черновик Release только с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`, без загруженных source- и runtime-архивов, и Release остаётся черновиком

#### Scenario: Publication remains manual

- **WHEN** черновик Release готов
- **THEN** workflow не публикует его; публикует только явное действие сопровождающего после обратной сверки скачанных байтов

## ADDED Requirements

### Requirement: Stable version is assigned by a tag on main

Номер стабильной версии SHALL присваиваться тегом `vX.Y.Z` на вершине `main` после слияния `develop` через merge-коммит и MUST NOT храниться в исходниках. Workflow SHALL отклонять неверный semver, неподтверждённое происхождение тега и версию не новее прочих стабильных тегов (собственный тег исключается). После продвижения `main` SHALL допускаться полный повтор подтверждённого запуска с неизменными тегом и SHA.

#### Scenario: Version comes from the tag

- **WHEN** на `main HEAD` создан тег `v0.5.0`
- **THEN** `release_id` манифеста, sidecar и встроенного payload равен `v0.5.0`, а commit и tree равны этому `main HEAD`

#### Scenario: Own tag is excluded from the freshness check

- **WHEN** тег `v0.5.0` уже существует в репозитории, а других тегов новее нет
- **THEN** проверка проходит и сборка начинается

#### Scenario: Tag not on main is refused

- **WHEN** тег `v0.5.0` указывает на коммит невлитой ветки, не достижимый из `main HEAD`
- **THEN** workflow завершается ошибкой до сборки и не создаёт черновик

#### Scenario: New tag on an arbitrary ancestor is refused

- **WHEN** новый тег указывает на предка текущей вершины `main`, даже если это прежний коммит слияния
- **THEN** сборщик и workflow отказывают до сборки; повтор отклонённого запуска не меняет решения

#### Scenario: Rerun after main moved forward passes

- **GIVEN** при первом допуске тега `v0.5.0` подтверждено совпадение его SHA с вершиной `main` после слияния `develop`
- **WHEN** повторяется тот же `run_id`, SHA тега неизменен и остался предком новой вершины, а более новых стабильных тегов нет
- **THEN** проверка происхождения проходит, сборка и 12 ячеек выполняются заново в текущей попытке

#### Scenario: Malformed or stale tag is refused

- **WHEN** тег не соответствует `vX.Y.Z` или его версия не строго больше прочих стабильных тегов
- **THEN** workflow завершается ошибкой и не создаёт черновик

#### Scenario: Workflow does not create tags

- **WHEN** workflow выпуска завершился
- **THEN** он не создаёт и не перемещает теги

### Requirement: Release acceptance runs in CI on the exact installer payload

Workflow выпуска SHALL собирать runtime-payload и self-extracting `install.sh` дважды из коммита тега, сравнивать байты и sidecar, прогонять матрицу 12 ячеек Podman на точном runtime-payload и требовать исполнения собранного `install.sh` в ячейках aio и `verify_distribution.py --installer` PASS до черновика.

#### Scenario: Repeat builds match

- **WHEN** runtime-payload и `install.sh` собираются дважды из коммита тега
- **THEN** байты payload, `install.sh` и их sidecar совпадают, а расхождение останавливает выпуск

#### Scenario: Matrix runs on the release payload

- **WHEN** релизный `install.sh` собран
- **THEN** 12 ячеек (aio, multi-node, panel-only × Debian 12/13, Ubuntu 24.04/26.04) запускаются с встроенным в него runtime-payload, и каждый `result.json` связывает commit, SHA-256 payload и сумму манифеста

#### Scenario: Built installer runs in aio cells

- **WHEN** ячейка aio получает артефакт с собранным self-extracting `install.sh`
- **THEN** `DIST-BOOTSTRAP` исполняет его без селектора при заблокированной сети, подтверждает размещение встроенного payload в `<commit>-<payload-sha256>` и отказ копии с изменённым байтом

### Requirement: Acceptance report proves all twelve cells

`install.sh.acceptance.json` SHALL связывать `installer_sha256`, идентичность встроенного архива и текущие `run_id` и `run_attempt` с 12 уникальными `cell_id` и всеми 12 ожидаемыми парами топологии и системы. Для каждой пары MUST быть подтверждены PASS, суммы `result.json` (`result/v2`) и независимого `expected-execution.json`; для каждой aio — исполнение именно этого установщика в `DIST-BOOTSTRAP`.

#### Scenario: Every cell contributes its own evidence

- **WHEN** проверены 12 отдельных комплектов текущей попытки по каталогу коммита и точным байтам выпуска
- **THEN** отчёт содержит идентификаторы, топологии, системы, вердикты и обе суммы для каждой ячейки

#### Scenario: Duplicate or stale evidence is refused

- **WHEN** повторяется `cell_id` или пара, отсутствует независимый план, обнаружен чужой запуск или попытка либо в aio нет доказательства исполнения этого `install.sh`
- **THEN** проверка завершается ненулево, отчёт PASS и черновик не создаются

#### Scenario: Incomplete or failed acceptance blocks the draft

- **WHEN** хотя бы одна ячейка отсутствует, не имеет `PASS` или суммы не совпали
- **THEN** `verify_distribution.py --installer` не даёт `PASS`, черновик не создаётся, а workflow завершается ненулево
