# Spec Delta

## MODIFIED Requirements

### Requirement: Release archive is built from a named clean commit

Сборщик SHALL отклонять грязное дерево и записывать commit и tree в файл суммы. Первичный кандидат SHALL собираться до тега из `source_commit` — проверенной вершины `develop` открытого PR в `main`. При явном восстановлении после слияния MUST использоваться та же ревизия из слитого PR. Скрипт MUST содержать вложение этого коммита. Воспроизведение из зафиксированной ревизии и версии не даёт нового допуска. `installer-dev-<commit>` MAY собираться из любого чистого коммита.

#### Scenario: A dirty tree is refused

- **GIVEN** a working tree with an uncommitted modification
- **WHEN** the release tool runs
- **THEN** it exits non-zero, names the modified paths, and writes no archive or installer

#### Scenario: The artifact names its commit

- **GIVEN** a clean tree at commit `abc1234`
- **WHEN** собирается `install.sh`
- **THEN** заголовок, манифест и файл суммы указывают на этот коммит и его дерево, а шаблон и рабочие файлы берутся из этого коммита

#### Scenario: The installer embeds the runtime payload

- **GIVEN** a clean tree at commit `abc1234`
- **WHEN** the self-extracting installer is built
- **THEN** the sidecar `install.sh.sha256` records `abc1234`, the tree identity, kind `installer` and the release identifier
- **AND** сумма извлечённых байтов совпадает с заголовком, а каталог сборки содержит только `install.sh` и `install.sh.sha256`

#### Scenario: Only the verified PR head may enter preparation

- **WHEN** SHA запроса, голова PR и `origin/develop` расходятся или выбран синтетический коммит слияния вместо головы PR
- **THEN** подготовка завершается ненулево до записи файлов, называя ожидаемый и полученный SHA

#### Scenario: Development candidate is not tied to main

- **GIVEN** a clean commit on `develop`
- **WHEN** собирается `install.sh` с идентификатором `installer-dev-<commit>`
- **THEN** the artifact is produced and records that commit and its tree

### Requirement: Release archive is byte-reproducible

Повторная сборка из одних входов одним инструментом SHALL давать одинаковые байты `install.sh`, его вложения и `install.sh.sha256` независимо от текущего времени, пользователя и владельцев файлов.

#### Scenario: Two builds compare equal

- **WHEN** сборщик дважды обрабатывает один коммит с одинаковой версией и `SOURCE_DATE_EPOCH`
- **THEN** скрипты и файлы сумм побайтово совпадают

#### Scenario: Metadata is normalised

- **WHEN** проверяется вложение
- **THEN** записи отсортированы, время, uid/gid и имена владельцев нормализованы, заголовок gzip не содержит времени запуска сборки

### Requirement: Source and runtime archives are distinct

Для новых выпусков и кандидатов сборщик SHALL формировать только `install.sh` и `install.sh.sha256`. Архив рабочего комплекта SHALL существовать лишь как сжатые в памяти данные внутри скрипта. Отдельные архивы исходников и рабочего комплекта MUST NOT создаваться или передаваться между заданиями поставки.

#### Scenario: Existing source invocation

- **WHEN** оператору нужны полные исходники выпуска
- **THEN** они доступны через Git по тегу и автоматические ссылки GitHub, без отдельной сборки исходников в конвейере

#### Scenario: Two artifacts from one commit

- **WHEN** сборщик формирует скрипт и файл суммы
- **THEN** вложение содержит только разрешённую часть того же коммита и сгенерированный манифест, а файл суммы относится ко всему скрипту

#### Scenario: Dirty runtime build

- **WHEN** дерево содержит отслеживаемые изменения или неигнорируемые неотслеживаемые файлы
- **THEN** сборка отказывает до записи результатов с перечислением путей

### Requirement: Runtime contents are explicitly permitted

Вложение MUST содержать только поимённо разрешённые отслеживаемые рабочие файлы, пользовательские руководства, лицензии и манифест. Отсутствие разрешённого файла, ссылка, подмодуль, небезопасный путь или запрещённый служебный файл MUST блокировать сборку.

#### Scenario: Development files remain outside

- **WHEN** коммит содержит `tests/`, `tools/`, `openspec/`, `.github/`, инструкции агентов или произвольный новый каталог
- **THEN** они не попадают в комплект, исходники в Git не меняются

#### Scenario: Manifest path attacks

- **WHEN** перечень содержит шаблон пути, абсолютный путь, `..`, повтор, symlink или gitlink
- **THEN** сборка отклоняется с именем записи без расширения или пропуска

#### Scenario: Unlisted new dependency

- **WHEN** рабочий код требует не включённый в перечень ресурс
- **THEN** проверка комплектности или приёмка завершается ошибкой без чтения ресурса из исходного дерева

### Requirement: Runtime provenance and file inventory are embedded

Вложение MUST содержать детерминированный `distribution.json` v1 с видом комплекта, версией, полными commit/tree, суммой разрешённого списка и отсортированным перечнем файлов с SHA-256, размером и правами. Манифест SHALL исключаться из собственного перечня. Заголовок скрипта SHALL связывать сумму вложения с его происхождением, `install.sh.sha256` — сумму скрипта с его именем и происхождением.

#### Scenario: Independent inventory inspection

- **WHEN** оператор читает распакованный комплект без Git и сети
- **THEN** доступны commit/tree, версия и ожидаемый перечень файлов

#### Scenario: Payload modification

- **WHEN** файл изменён, удалён или добавлен
- **THEN** проверка перечня отвергает комплект

#### Scenario: No cyclic digest

- **WHEN** проверяется манифест
- **THEN** его сумма вычисляется по фактическим байтам при приёмке, сумма вложения берётся из заголовка; обе суммы не требуются внутри манифеста

### Requirement: Runtime builds are reproducible

При одинаковых коммите, версии, перечне и эффективном `SOURCE_DATE_EPOCH` вложение SHALL воспроизводиться побайтово, с правами исполнения из Git и без зависимости от локального uid, umask и времени запуска.

#### Scenario: Repeat runtime build

- **WHEN** сборки выполняются в разных каталогах с разными umask и временем запуска
- **THEN** совпадают вложения, манифесты, скрипты и файлы сумм

#### Scenario: Target commit controls selection

- **WHEN** чистое дерево сборщика новее запрошенного коммита
- **THEN** шаблон, перечень и содержимое берутся из запрошенного коммита

### Requirement: Publication preserves immutable installer identities

Stable self-extracting `install.sh` SHALL публиковаться как asset обычного versioned Release, dev installer — точного prerelease `installer-dev-<full-SHA>`. Опубликованные байты MUST не заменяться. Приёмка и SHA-256 SHALL относиться к runtime-payload, встроенному в `install.sh`. Source- и runtime-архивы tar.gz MUST NOT быть ассетами Release. Публикация MUST оставаться явным ручным действием сопровождающего.

#### Scenario: Stable publication

- **WHEN** сопровождающий публикует self-extracting `install.sh` для stable-тега
- **THEN** доступны `install.sh`, его sidecar `install.sh.sha256` и `install.sh.acceptance.json` с совпадающими commit, tree, суммой установщика и суммой встроенного payload

#### Scenario: Development publication

- **WHEN** публикуется dev-сборка
- **THEN** prerelease содержит полный SHA в идентификаторе и манифесте и не становится latest stable

#### Scenario: No remote side effects from building

- **WHEN** локальная сборка, локальная приёмка или статические проверки PR завершились успешно без тега выпуска
- **THEN** они не создают Release, не двигают tag, не загружают assets и не меняют права репозитория автоматически

#### Scenario: Finalize Release produces only a draft release

- **WHEN** Finalize Release подтвердил комплект без пересборки и прогонов и создал или проверил тег `vX.Y.Z` на коммите слияния
- **THEN** создаётся черновик Release только с `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`, без загруженных source- и runtime-архивов, и Release остаётся черновиком

#### Scenario: Publication remains manual

- **WHEN** черновик Release готов
- **THEN** workflow не публикует его; публикует только явное действие сопровождающего после обратной сверки скачанных байтов

## ADDED Requirements

### Requirement: The tag confirms the prepared version and source tree

Версию SHALL задавать сопровождающий при Prepare Release без записи в исходники. Она MUST быть новой и строго больше стабильных тегов. Тег `vX.Y.Z` SHALL совпадать с версией допущенного кандидата и указывать на коммит слияния проверенного PR на вершине `main`. Отчёт MUST связывать `source_commit`, `release_commit` и общее дерево без изменения скрипта и файла суммы.

#### Scenario: Tag confirms both identities

- **WHEN** на `main HEAD` создан тег `v0.5.0`
- **THEN** версия уже присутствует в установщике, родителями `release_commit` являются проверенная база и `source_commit` слитого PR, деревья `source_commit` и `release_commit` идентичны; любое расхождение блокирует черновик

#### Scenario: Own tag is excluded from the freshness check

- **WHEN** тег `v0.5.0` уже существует в репозитории, а других тегов новее нет
- **THEN** при оформлении собственный тег исключают из сравнения с прочими версиями, сборку не запускают

#### Scenario: Tag not on main is refused

- **WHEN** тег `v0.5.0` указывает на коммит невлитой ветки, не достижимый из `main HEAD`
- **THEN** оформление завершается ошибкой без создания черновика

#### Scenario: New tag on an arbitrary ancestor is refused

- **WHEN** новый тег указывает на предка текущей вершины `main`, даже если это прежний коммит слияния
- **THEN** процесс оформления отказывает до создания черновика; повтор отклонённого запуска не меняет решения

#### Scenario: Rerun after main moved forward passes

- **GIVEN** при первом допуске тега `v0.5.0` подтверждено совпадение его SHA с вершиной `main` после слияния `develop`
- **WHEN** повторяется тот же `run_id`, SHA тега неизменен и остался предком новой вершины, а более новых стабильных тегов нет
- **THEN** разрешена лишь повторная сверка и дозагрузка недостающих файлов того же кандидата без пересборки, прогонов и замены отличающихся байтов

#### Scenario: Malformed or stale tag is refused

- **WHEN** тег не соответствует `vX.Y.Z` или его версия не строго больше прочих стабильных тегов
- **THEN** workflow завершается ошибкой и не создаёт черновик

#### Scenario: Only Finalize Release creates the stable tag

- **WHEN** завершение подтвердило слияние, версию и точные байты кандидата
- **THEN** отсутствующий тег создаётся только на проверенной вершине `main` и перечитывается до загрузки файлов; при повторе существующий тег допускается только при точном совпадении, никогда не перемещается и не удаляется
- **AND** создание тега само по себе не запускает выпуск и не заменяет проверку кандидата

### Requirement: Release acceptance runs in CI on the exact installer payload

Prepare Release SHALL до слияния дважды собирать `install.sh` из `source_commit`, сравнивать скрипты и файлы сумм, передавать одну совпавшую пару всем 12 ячейкам QEMU в GitHub Actions и требовать исполнения собранного `install.sh` в ячейках aio и `verify_distribution.py --installer` PASS до черновика.

#### Scenario: Repeat builds match

- **WHEN** `install.sh` собирается дважды из одного `source_commit` с одной версией
- **THEN** совпадают байты скрипта, включая вложение, и `install.sh.sha256`, а расхождение останавливает выпуск

#### Scenario: Matrix runs on the release payload

- **WHEN** релизный `install.sh` собран
- **THEN** 12 ячеек (aio, multi-node, panel-only × Debian 12/13, Ubuntu 24.04/26.04) используют только вложение переданного установщика, и каждый `result.json` связывает commit, `installer_sha256`, сумму вложения и сумму манифеста с независимым планом

#### Scenario: Built installer runs in aio cells

- **WHEN** ячейка aio получает артефакт с собранным self-extracting `install.sh`
- **THEN** `DIST-BOOTSTRAP` исполняет его без селектора при заблокированной сети, подтверждает размещение встроенного payload в `<commit>-<payload-sha256>` и отказ копии с изменённым байтом

### Requirement: Acceptance report proves all twelve cells

`candidate.acceptance.json` SHALL соответствовать `acceptance-journeys`: `release`, `github`, `installer-artifact`, репозиторий и PR, версия, база, исходная ревизия и дерево, ревизия средств проверки, суммы поставки и каталога, попытка и кампания, 12 уникальных пар QEMU и `cell_id`. Для каждой MUST подтверждаться PASS и суммы `result.json`, независимого `expected-execution.json` и доказательств. Старый v2 или `<archive>.acceptance.json` не подтверждают выпуск.

#### Scenario: Холодная загрузка входит в матрицу кандидата

- **WHEN** проверяются четыре `aio`
- **THEN** каждая подтверждает `LOCAL-01`, `DIST-BOOTSTRAP`, выключение, холодную загрузку и восстановление на том же диске с проверкой подписки и передачей Hysteria2 на том же установщике; обычная перезагрузка, другая сборка или пропуск блокируют подтверждение
- **AND** `candidate_acceptance_sha256` в метаданных подготовки сверяется с точными байтами отчёта до допуска и включается в отчёт публикации без четвёртого публичного файла

#### Scenario: An old pass cannot survive a failed verification

- **WHEN** запускается новая проверка
- **THEN** её выход изолирован от прежних попыток, прежний PASS по пути результата недоступен до начала проверки, новый отчёт появляется атомарно только после полного успеха

#### Scenario: The public report binds the immutable candidate

- **WHEN** подтверждён тег на коммите слияния
- **THEN** отдельный `install.sh.acceptance.json` содержит проверенные поля и исходы внутреннего отчёта, SHA-256 его исходных байтов, тег, `release_commit` и идентичные `source_tree` и `release_tree`; исходный отчёт, скрипт и файл суммы не меняются

#### Scenario: Every cell contributes its own evidence

- **WHEN** проверены 12 отдельных комплектов одной попытки подготовки по каталогу коммита и точным байтам выпуска, успешно завершены оба разбора восстановления по четырём ОС
- **THEN** отчёт содержит идентификаторы, топологии, системы, вердикты и обе суммы для каждой ячейки

#### Scenario: Duplicate or stale evidence is refused

- **WHEN** повторяется `cell_id` или пара, отсутствует независимый план, обнаружен чужой запуск или попытка либо в aio нет доказательства исполнения этого `install.sh`
- **THEN** проверка завершается ненулево, отчёт PASS и черновик не создаются

#### Scenario: Incomplete or failed acceptance blocks the draft

- **WHEN** хотя бы одна ячейка отсутствует, не имеет `PASS` или суммы не совпали
- **THEN** `verify_distribution.py --installer` не даёт `PASS`, черновик не создаётся, а workflow завершается ненулево
