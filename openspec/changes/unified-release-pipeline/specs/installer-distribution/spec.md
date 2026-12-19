# Spec Delta

## ADDED Requirements

### Requirement: Quick Start names no fixed release version

Блоки Quick Start в `README.md` и `README.ru.md`, а также повторяющий его блок установки SHALL скачивать загрузчик последнего стабильного Release по адресу без номера версии (`releases/latest/download/install.sh`) и MUST NOT фиксировать конкретную версию. Проверяющие тесты MUST NOT требовать литерал версии.

#### Scenario: Quick start downloads the latest stable loader

- **WHEN** читается блок Quick Start в `README.md` или `README.ru.md`
- **THEN** он скачивает `install.sh` по адресу `releases/latest/download/install.sh`, не содержит литерала версии и не использует `git clone`

#### Scenario: Version literal is gone from required links

- **WHEN** README, инструкции установки и `tests/test_readme.py` проверяются на закреплённую версию
- **THEN** обязательной ссылки или проверки с конкретным номером версии нет; исторические записи о прошлых выпусках в `docs/DISTRIBUTION.md` этому не мешают

### Requirement: Develop entrypoint runs the unreleased installer

Документация SHALL описывать отдельный способ запустить ещё не выпущенный установщик из ветки `develop`: получить ветку `develop` и запустить `gowave-auto.sh` из checkout, с явным предупреждением, что это не стабильный комплект и без гарантий выпуска.

#### Scenario: Develop checkout is documented

- **WHEN** пользователь ищет, как запустить функции, ещё не попавшие в стабильный выпуск
- **THEN** документация даёт команду получения ветки `develop` и запуска `gowave-auto.sh` из checkout и называет её нестабильной

#### Scenario: Quick start stays on the stable package

- **WHEN** пользователь следует основному Quick Start
- **THEN** он получает только последний стабильный комплект и не клонирует Git
