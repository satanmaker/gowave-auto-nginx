# Spec Delta

## MODIFIED Requirements

### Requirement: Installer selection is separate from Panel channel

Загрузчик MUST выбирать версию установщика независимо от канала обновления Panel. Self-extracting `install.sh` без селектора SHALL использовать встроенный payload своей версии; шаблон без payload или явный `--installer-version stable` SHALL выбирать последний stable-релиз. Явный release tag или полный SHA dev-сборки SHALL фиксировать выбор. Неопубликованная версия MUST завершаться ошибкой без fallback на другую версию или git clone.

#### Scenario: Default stable selection

- **WHEN** пользователь запускает шаблон `install.sh` без селектора версии
- **THEN** выбирается последний обычный GitHub Release, проверяется наличие self-extracting `install.sh` и фиксируются его tag, commit и digest до загрузки и исполнения
- **AND** prerelease не считается stable

#### Scenario: Embedded installer uses its own payload

- **WHEN** пользователь запускает self-extracting `install.sh` без селектора версии
- **THEN** используется встроенный payload этой версии, проверяются его SHA-256, commit, tree, release и перечень файлов, и сеть для получения payload не требуется

#### Scenario: Exact version selection

- **WHEN** пользователь указывает release tag `v1.2.3`
- **THEN** загружается только self-extracting `install.sh` этого тега с sidecar, а отсутствие комплекта даёт ненулевой выход и понятную ошибку

#### Scenario: Exact development selection

- **WHEN** пользователь выбирает dev-сборку с полным 40-символьным SHA
- **THEN** используется только prerelease `installer-dev-<SHA>` с тем же SHA в манифесте
- **AND** отсутствие публикации не заменяется загрузкой HEAD ветки develop

#### Scenario: Legacy release selection

- **WHEN** пользователь указывает тег выпуска без ассета `install.sh.sha256` (например, `v0.4.2` и ранее), где есть runtime-архив с sidecar
- **THEN** загружается и проверяется runtime-комплект этого тега по прежней схеме

#### Scenario: An incomplete new release is not a legacy release

- **WHEN** для нового установщика не удалось получить или проверить `install.sh.sha256`
- **THEN** выбор завершается ошибкой без попытки скачать архив вместо установщика

#### Scenario: Standalone installation needs only the script

- **WHEN** в пустом каталоге без доступа к загрузкам запускают собранный `install.sh` без селектора
- **THEN** проверка вложения и размещение комплекта не требуют соседнего архива, файла суммы или отчёта

#### Scenario: Existing Panel channel command

- **WHEN** пользователь передаёт `-- channel dev` загрузчику
- **THEN** аргументы `channel dev` передаются существующему установщику без изменения смысла команды и без выбора dev-сборки установщика

### Requirement: Verification precedes execution

При загрузке скрипта MUST проверяться HTTPS, выбранная версия, SHA-256 файла по `install.sh.sha256` и совпадение release, commit и tree с заголовком. Автономный запуск SHALL обходиться без внешних файлов. До размещения MUST проверяться сумма вложения, структура, манифест и перечень файлов. Ошибка MUST давать ненулевой выход без запуска комплекта, изменения сервисов, активной версии, черновика развёртывания или исходных деревьев.

#### Scenario: Damaged download

- **WHEN** архив или `install.sh` не соответствует опубликованной SHA-256
- **THEN** установщик не запускается и существующая установленная версия остаётся доступной

#### Scenario: Tampered embedded payload

- **WHEN** встроенный в `install.sh` payload не соответствует встроенному digest, заголовку или перечню файлов
- **THEN** комплект отвергается до запуска и ничего не размещается в каталоге версии

#### Scenario: Wrong release identity

- **WHEN** в манифесте или заголовке payload другая версия, commit либо kind, чем выбранные при разрешении релиза
- **THEN** комплект отвергается до запуска

#### Scenario: Missing assets and network errors

- **WHEN** сервер возвращает 404, 403, timeout, невалидные метаданные или отсутствующий sidecar
- **THEN** загрузчик сообщает этап сбоя, завершает работу ненулево и не пытается установить исходники вместо комплекта

#### Scenario: Trust is described accurately

- **WHEN** оператор читает инструкции проверки комплекта
- **THEN** документ различает HTTPS и контрольную сумму из того же источника от независимой подписи издателя и не заявляет наличие несуществующей подписи

## ADDED Requirements

### Requirement: Quick Start names no fixed release version

Блоки Quick Start в `README.md` и `README.ru.md`, а также повторяющий его блок установки SHALL скачивать загрузчик последнего стабильного Release по адресу без номера версии (`releases/latest/download/install.sh`) и MUST NOT фиксировать конкретную версию. Аудит `tools.readme_audit` MUST NOT требовать литерал версии.

#### Scenario: Quick start downloads the latest stable loader

- **WHEN** читается блок Quick Start в `README.md` или `README.ru.md`
- **THEN** он скачивает `install.sh` по адресу `releases/latest/download/install.sh`, не содержит литерала версии и не использует `git clone`

#### Scenario: Version literal is gone from required links

- **WHEN** `python3 -m tools.readme_audit --self-check` проверяет оба README и активные инструкции установки
- **THEN** обязательной ссылки или проверки с конкретным номером версии нет; исторические записи о прошлых выпусках в `docs/DISTRIBUTION.md` этому не мешают

### Requirement: Develop entrypoint runs the unreleased installer

Документация SHALL описывать отдельный способ запустить ещё не выпущенный установщик из ветки `develop`: получить ветку `develop` и запустить `gowave-auto.sh` из checkout, с явным предупреждением, что это не стабильный комплект и без гарантий выпуска.

#### Scenario: Develop checkout is documented

- **WHEN** пользователь ищет, как запустить функции, ещё не попавшие в стабильный выпуск
- **THEN** документация даёт команду получения ветки `develop` и запуска `gowave-auto.sh` из checkout и называет её нестабильной

#### Scenario: Quick start stays on the stable package

- **WHEN** пользователь следует основному Quick Start
- **THEN** он получает только последний стабильный комплект и не клонирует Git

### Requirement: Release ships one self-extracting installer

Release SHALL содержать один самодостаточный `install.sh` со встроенным сжатым runtime-payload и его sidecar `install.sh.sha256`; tar.gz-архивы (runtime и source) MUST NOT загружаться как ассеты Release. Установщик SHALL извлекать payload только после проверки встроенного SHA-256, заголовка и перечня файлов и размещать его в каталоге версии `<commit>-<payload-sha256>`.

#### Scenario: Single installer asset

- **WHEN** пользователь открывает загруженные ассеты опубликованного стабильного Release
- **THEN** среди них есть `install.sh`, `install.sh.sha256` и `install.sh.acceptance.json`, но нет загруженных tar.gz-архивов runtime или source
- **AND** автоматические ссылки `Source code (tar.gz)` и `(zip)`, которые GitHub генерирует по тегу, остаются и не считаются ассетами проекта

#### Scenario: Download checks the build commit, not the merge commit

- **WHEN** загрузчик получает стабильный установщик по выбранному тегу
- **THEN** версия должна совпасть с тегом, `commit` и `tree` из файла суммы — с заголовком и манифестом исходной сборки; `commit` не сравнивается с SHA слияния, связь с ним проверяет оформление выпуска
- **AND** для точной dev-сборки дополнительно требуется совпадение с полным запрошенным SHA

#### Scenario: Promotion does not rewrite the installed identity

- **WHEN** пользователь устанавливает опубликованный по тегу проверенный кандидат
- **THEN** скрипт, файл суммы и каталог сохраняют `commit` исходной сборки (`source_commit`), а отчёт отдельно указывает коммит слияния `release_commit` с тем же деревом
- **AND** до ручной публикации кандидат и черновик не меняют выбор `stable`

#### Scenario: Embedded payload is verified before extraction

- **WHEN** self-extracting `install.sh` запускается
- **THEN** до размещения файлов проверяются SHA-256 встроенного payload и каждая запись перечня, а несовпадение останавливает установку
