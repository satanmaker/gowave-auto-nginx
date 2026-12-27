# release-artifacts Specification

## Purpose

Defines how this project builds, binds and verifies release artifacts: the archive must be built from a named clean commit, byte-reproducible from that commit, and accompanied by integrity sidecars, so a published artifact can be traced to the reviewed tree and checked independently.

## Requirements

### Requirement: Release archive is built from a named clean commit

The release tool SHALL refuse to build from a dirty working tree, SHALL export the requested commit into an isolated directory, and SHALL record that commit and its tree identity in the artifact name and sidecar.

#### Scenario: A dirty tree is refused

- **GIVEN** a working tree with an uncommitted modification
- **WHEN** the release tool runs
- **THEN** it exits non-zero, names the modified paths, and writes no archive

#### Scenario: The artifact names its commit

- **GIVEN** a clean tree at commit `abc1234`
- **WHEN** the archive is built
- **THEN** the artifact name and its sidecar record `abc1234` and the tree identity, and the archive contents equal `git archive abc1234`

### Requirement: Release archive is byte-reproducible

Two builds of the same commit with the same tool SHALL produce byte-identical archives and identical SHA-256 sidecars, independent of wall-clock time, user and file ownership.

#### Scenario: Two builds compare equal

- **GIVEN** one clean commit
- **WHEN** the release tool runs twice
- **THEN** both archives have the same SHA-256 and the sidecars match

#### Scenario: Metadata is normalised

- **WHEN** the archive is inspected
- **THEN** member mtimes, uid/gid and owner names are normalised, names are sorted, and the gzip header carries no build time

### Requirement: Verification failures fail the release

A signature, digest or prerequisite verification failure SHALL fail the release and name the failing check. It SHALL NOT be swallowed, and it SHALL NOT be recorded as a skipped case.

#### Scenario: A signature failure is loud

- **GIVEN** a sidecar whose signature cannot be verified
- **WHEN** the release verification runs
- **THEN** the release fails, the failing case is named, and no case disappears from the report

#### Scenario: A prerequisite failure reports INCOMPLETE

- **GIVEN** a release check whose prerequisite is absent
- **WHEN** the check ends
- **THEN** both the exit status and the artifact record INCOMPLETE, not FAIL

### Requirement: Source and runtime archives are distinct
Релиз MUST различать полный source-архив и компактный runtime-архив по имени и виду. Существующий source-интерфейс и равенство его состава `git archive <commit>` SHALL сохраняться. Runtime SHALL собираться из того же точного чистого коммита, не из рабочего дерева, и не SHALL называться полным экспортом исходников.

#### Scenario: Existing source invocation
- **WHEN** сопровождающий использует существующий вызов сборщика без выбора runtime
- **THEN** сохраняются имя, полный состав source-архива и его sidecar, включая файлы вне рабочих каталогов

#### Scenario: Two artifacts from one commit
- **WHEN** для одного коммита собираются source и runtime
- **THEN** имена не пересекаются, оба записывают исходные commit/tree, а runtime содержит только разрешённую проекцию и генерируемый манифест

#### Scenario: Dirty runtime build
- **WHEN** runtime запрашивается из дерева с отслеживаемыми или неигнорируемыми неотслеживаемыми изменениями
- **THEN** сборка отвергается до записи результатов с перечислением изменённых путей

### Requirement: Runtime contents are explicitly permitted
Runtime MUST содержать только поимённо разрешённые отслеживаемые рабочие файлы, пользовательские руководства и лицензии плюс встроенный манифест. Новые файлы MUST не попадать автоматически. Отсутствующий разрешённый файл, ссылка, submodule, небезопасный путь или запрещённый служебный файл MUST блокировать сборку.

#### Scenario: Development files remain outside
- **WHEN** исходный коммит содержит `tests/`, `tools/`, `openspec/`, `.github/`, инструкции агентов и произвольный новый каталог
- **THEN** ни один такой путь не входит в runtime и исходники остаются неизменными в репозитории и source-архиве

#### Scenario: Manifest path attacks
- **WHEN** разрешённый список содержит glob, абсолютный путь, `..`, повторный путь, symlink или gitlink
- **THEN** сборка отклоняется с именем записи, без молчаливого расширения списка или пропуска

#### Scenario: Unlisted new dependency
- **WHEN** рабочий код начинает требовать новый ресурс, которого нет в разрешённом списке
- **THEN** проверка комплектности или приёмка из архива падает, а не использует ресурс из исходного checkout

### Requirement: Runtime provenance and file inventory are embedded
Runtime MUST включать детерминированный манифест формата v1: kind, release identifier, полный commit/tree, digest разрешённого списка и отсортированный перечень payload-файлов с SHA-256, размером и режимом. Сам манифест SHALL исключаться из собственного перечня. Внешний sidecar MUST связывать digest всего архива с его именем и происхождением.

#### Scenario: Independent inventory inspection
- **WHEN** оператор читает распакованный комплект без Git и без доступа к сети
- **THEN** он может определить исходный commit/tree, версию и полный ожидаемый перечень рабочих файлов

#### Scenario: Payload modification
- **WHEN** в комплекте изменён, удалён или добавлен файл
- **THEN** проверка перечня обнаруживает расхождение и комплект не считается корректным

#### Scenario: No cyclic digest
- **WHEN** проверяется манифест
- **THEN** digest самого манифеста или содержащего его архива не требуется внутри этого же манифеста; digest архива берётся из sidecar, а сумма байтов манифеста вычисляется при приёмке и записывается в её результат

### Requirement: Runtime builds are reproducible
Две runtime-сборки одного коммита, release identifier, разрешённого списка и эффективного SOURCE_DATE_EPOCH MUST иметь одинаковые байты архива и sidecar. Метаданные SHALL нормализоваться как у source-сборки; права исполнения рабочих скриптов SHALL сохраняться по Git, а локальные uid, umask и время сборки MUST не влиять на результат.

#### Scenario: Repeat runtime build
- **WHEN** один вход собирается в разных каталогах с разным временем запуска и umask
- **THEN** совпадают SHA-256, байты архива, встроенный манифест и sidecar

#### Scenario: Target commit controls selection
- **WHEN** чистое дерево сборщика находится на более новом коммите, чем явно запрошенный коммит
- **THEN** список разрешённых файлов и payload берутся из запрошенного коммита, а не из нового рабочего дерева

### Requirement: Acceptance identifies the actual runtime bytes
Публикуемый runtime MUST пройти проверку состава и приёмку без доступа продукта к исходному дереву. Отчёт SHALL связывать commit, SHA-256 архива и топологию/дистрибутив с результатом. Пересборка с другим digest MUST требовать повторной приёмки. Существующие проверки исходников SHALL сохраняться.

#### Scenario: Product cannot fall back to source
- **WHEN** runtime проходит контейнерную приёмку
- **THEN** продукт запускается из распакованного архива, а исходные modules/assets недоступны ему по `/repo` или альтернативному PYTHONPATH
- **AND** тестовый контроллер может оставаться снаружи продукта, используя свой каталог cases и инструментов

#### Scenario: Supported matrix
- **WHEN** изменение признаётся готовым к поставке
- **THEN** runtime проходит aio, multi-node и panel-only на Debian 12/13 и Ubuntu 24.04/26.04, а отчёты содержат digest проверенного архива

#### Scenario: Manifest digest uses exact archived bytes
- **WHEN** вычисляется `runtime_manifest_sha256` для результата приёмки
- **THEN** используется SHA-256 точных байтов содержимого записи `distribution.json` проверенного архива, включая завершающий LF, без заголовков tar/gzip и без повторной сериализации JSON
- **AND** распакованный файл имеет ту же сумму; изменение пробелов или перевода строки меняет сумму даже при равнозначном JSON

#### Scenario: Publication independently checks manifest digest
- **WHEN** проверяются доказательства перед публикацией
- **THEN** средство проверки самостоятельно вычисляет сумму манифеста из проверенного архива и сверяет её с каждой ячейкой приёмки; согласованные между собой, но неверные суммы в отчётах отвергаются

#### Scenario: Rebuilt archive differs
- **WHEN** перед публикацией digest отличается от digest успешного отчёта
- **THEN** публикационная проверка завершается ненулево и не выдаёт старую приёмку за подтверждение нового архива

#### Scenario: Verification or prerequisites fail
- **WHEN** проверка digest, структуры или происхождения не проходит либо необходимая приёмка отсутствует
- **THEN** выпуск блокируется с именем проверки; отсутствующая предпосылка фиксируется как INCOMPLETE и не превращается в успех

### Requirement: Publication preserves immutable installer identities
Stable runtime SHALL публиковаться как asset обычного versioned Release, dev runtime — точного prerelease `installer-dev-<full-SHA>`. Опубликованные байты идентификатора MUST не заменяться другими байтами. Приёмка и SHA-256 SHALL относиться к скачиваемому asset. Публикация MUST оставаться отдельным явным действием сопровождающего.

#### Scenario: Stable publication
- **WHEN** сопровождающий публикует runtime для stable-тега
- **THEN** доступны runtime-архив, его sidecar и подтверждение приёмки с совпадающими commit и digest

#### Scenario: Development publication
- **WHEN** публикуется dev-сборка
- **THEN** prerelease содержит полный SHA в идентификаторе и манифесте и не становится latest stable

#### Scenario: No remote side effects from building
- **WHEN** локальная сборка или обычный CI завершились успешно
- **THEN** они не создают Release, не двигают tag, не загружают assets и не меняют права репозитория автоматически

### Requirement: Cascade runtime modules and CLI documentation stay synchronized
Разрешённый список `packaging/runtime-files.txt` SHALL содержать все поставляемые Python-модули каскада, включая `modules/cascade.py`, `modules/cascade_backup.py`, `modules/cascade_cli.py`. Оба README MUST согласованно документировать `cascade`: исполняемые Bash-блоки, ASCII-идентификаторы и канонические термины. Самостоятельные статические проверки MUST сохранять эти гарантии без зависимости от удаляемых unit-классов.

#### Scenario: Runtime selection and paired bilingual documentation pass CI checks
- **WHEN** самостоятельные проверки состава runtime, парности README и терминологии запускаются в быстром контуре CI
- **THEN** все поставляемые файлы `modules/` и `assets/` соответствуют `packaging/runtime-files.txt`, а `gowave-auto.sh cascade` согласованно описан в `README.md` и `README.ru.md`
- **AND** команды и технические идентификаторы двух README согласованы, запрещённая терминология отсутствует; проверки не требуют `tests.test_runtime_distribution`, `tests.test_readme` или `tests.test_terminology_guard`.

#### Scenario: Broken runtime inventory or paired documentation fails static acceptance
- **WHEN** поставляемый модуль отсутствует в разрешённом списке, из README удалена команда `gowave-auto.sh cascade` либо нарушена парность исполняемых блоков или технических идентификаторов
- **THEN** соответствующая самостоятельная проверка завершается ненулевым исходом с указанием нарушения до продуктового развёртывания; успешные остальные проверки не скрывают отказ.
