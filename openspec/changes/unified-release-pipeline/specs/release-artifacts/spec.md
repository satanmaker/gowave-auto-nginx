# Spec Delta

## MODIFIED Requirements

### Requirement: Release archive is built from a named clean commit

The release tool SHALL refuse a dirty tree and record the commit and tree in the artifact sidecar. The published artifact SHALL be a self-extracting `install.sh` with an embedded runtime payload from that commit; tar.gz archives MUST NOT be published as Release assets. A stable semver release SHALL be built only from a commit reachable from `main`, naming both commits on refusal. The `installer-dev-<commit>` candidate MAY be built from any commit.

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

Номер стабильной версии SHALL присваиваться тегом `vX.Y.Z` на линии `main` на этапе выпуска и MUST NOT храниться в исходниках. Workflow SHALL отклонять тег не формата semver, тег на коммите не из `main` и тег не новее прочих стабильных тегов (сам выпускаемый тег из сравнения исключается).

#### Scenario: Version comes from the tag

- **WHEN** на `main HEAD` создан тег `v0.5.0`
- **THEN** `release_id` манифеста, sidecar и встроенного payload равен `v0.5.0`, а commit и tree равны этому `main HEAD`

#### Scenario: Own tag is excluded from the freshness check

- **WHEN** тег `v0.5.0` уже существует в репозитории, а других тегов новее нет
- **THEN** проверка проходит и сборка начинается

#### Scenario: Tag not on main is refused

- **WHEN** тег `v0.5.0` указывает на коммит невлитой ветки, не достижимый из `main HEAD`
- **THEN** workflow завершается ошибкой до сборки и не создаёт черновик

#### Scenario: Rerun after main moved forward passes

- **WHEN** тег `v0.5.0` указывает на предка `main HEAD`, а более новых стабильных тегов нет
- **THEN** повторный запуск проходит проверку тега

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

#### Scenario: Incomplete or failed acceptance blocks the draft

- **WHEN** хотя бы одна ячейка отсутствует, не имеет `PASS` или суммы не совпали
- **THEN** `verify_distribution.py --installer` не даёт `PASS`, черновик не создаётся, а workflow завершается ненулево
