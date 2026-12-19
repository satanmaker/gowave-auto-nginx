# Spec Delta

## MODIFIED Requirements

### Requirement: Release archive is built from a named clean commit

The release tool SHALL refuse to build from a dirty working tree, SHALL export the requested commit into an isolated directory, and SHALL record that commit and its tree identity in the artifact name and sidecar. A stable semantic-version release SHALL be built only from the tip of `main`; any other commit SHALL be refused, naming the requested commit and the current `main` tip. The `installer-dev-<commit>` candidate MAY be built from any commit.

#### Scenario: A dirty tree is refused

- **GIVEN** a working tree with an uncommitted modification
- **WHEN** the release tool runs
- **THEN** it exits non-zero, names the modified paths, and writes no archive

#### Scenario: The artifact names its commit

- **GIVEN** a clean tree at commit `abc1234`
- **WHEN** the archive is built
- **THEN** the artifact name and its sidecar record `abc1234` and the tree identity, and the archive contents equal `git archive abc1234`

#### Scenario: Stable release from a non-main commit is refused

- **GIVEN** a clean commit that is not the tip of `main`
- **WHEN** the release tool is asked for a runtime or source archive with a semantic version identifier
- **THEN** it exits non-zero, names the requested commit and the `main` tip, and writes no archive

#### Scenario: Development candidate is not tied to main

- **GIVEN** a clean commit on `develop`
- **WHEN** the runtime candidate is built with `installer-dev-<commit>`
- **THEN** the archive is produced and records that commit and its tree

### Requirement: Publication preserves immutable installer identities

Stable runtime SHALL публиковаться как asset обычного versioned Release, dev runtime — точного prerelease `installer-dev-<full-SHA>`. Опубликованные байты идентификатора MUST не заменяться другими байтами. Приёмка и SHA-256 SHALL относиться к скачиваемому asset. Публикация MUST оставаться отдельным явным действием сопровождающего; workflow выпуска по тегу создаёт только черновик.

#### Scenario: Stable publication

- **WHEN** сопровождающий публикует runtime для stable-тега
- **THEN** доступны runtime-архив, его sidecar и подтверждение приёмки с совпадающими commit и digest

#### Scenario: Development publication

- **WHEN** публикуется dev-сборка
- **THEN** prerelease содержит полный SHA в идентификаторе и манифесте и не становится latest stable

#### Scenario: No remote side effects from building

- **WHEN** локальная сборка, PR-матрица или обычный CI завершились успешно без тега выпуска
- **THEN** они не создают Release, не двигают tag, не загружают assets и не меняют права репозитория автоматически

#### Scenario: Tag push produces only a draft release

- **WHEN** workflow выпуска по тегу `vX.Y.Z` на `main HEAD` завершил сборку, приёмку и проверку
- **THEN** создаётся черновик Release с runtime-архивом, sidecar, `acceptance.json`, source-архивом и `install.sh` из этого коммита, и Release остаётся черновиком

#### Scenario: Publication remains manual

- **WHEN** черновик Release готов
- **THEN** workflow не публикует его; публикует только явное действие сопровождающего после обратной сверки скачанных байтов

## ADDED Requirements

### Requirement: Stable version is assigned by a tag on main

Номер стабильной версии SHALL присваиваться тегом `vX.Y.Z` на вершине `main` на этапе выпуска и MUST NOT храниться в исходниках как закреплённая версия. Workflow выпуска SHALL отклонять тег не формата semver, тег не на `main HEAD` и тег не новее последнего стабильного тега, ничего не собирая и не публикуя.

#### Scenario: Version comes from the tag

- **WHEN** на `main HEAD` создан тег `v0.5.0`
- **THEN** `release_id` архивов, манифеста и sidecar равен `v0.5.0`, а commit и tree равны этому `main HEAD`

#### Scenario: Tag not on main is refused

- **WHEN** тег `v0.5.0` указывает на коммит, не равный `main HEAD`
- **THEN** workflow завершается ошибкой до сборки и не создаёт черновик

#### Scenario: Malformed or stale tag is refused

- **WHEN** тег не соответствует `vX.Y.Z` или не новее последнего стабильного тега
- **THEN** workflow завершается ошибкой и не создаёт черновик

#### Scenario: Workflow does not create tags

- **WHEN** workflow выпуска завершился
- **THEN** он не создаёт и не перемещает теги

### Requirement: Release acceptance runs in CI on the exact archive

Workflow выпуска SHALL собирать source-архив один раз и runtime-архив дважды из `main HEAD`, сравнивать байты и sidecar двух runtime-сборок, прогонять полную матрицу 12 ячеек Podman на этом архиве в GitHub Actions и требовать `verify_distribution.py` PASS до создания черновика.

#### Scenario: Repeat runtime build matches

- **WHEN** runtime собирается дважды из `main HEAD`
- **THEN** байты архивов и sidecar совпадают, а расхождение останавливает выпуск

#### Scenario: Matrix runs on the release archive

- **WHEN** релизный архив собран
- **THEN** 12 ячеек (aio, multi-node, panel-only × Debian 12/13, Ubuntu 24.04/26.04) запускаются с этим архивом, и каждый `result.json` связывает commit, SHA-256 архива и сумму манифеста

#### Scenario: Incomplete or failed acceptance blocks the draft

- **WHEN** хотя бы одна ячейка отсутствует, не имеет `PASS` или суммы не совпали
- **THEN** `verify_distribution.py` не даёт `PASS`, черновик не создаётся, а workflow завершается ненулево
