# Дельта ci-pipeline

## ADDED Requirements

### Requirement: Nonroot CI executes Cascade validation with pinned Xray

Набор `nonroot` в GitHub Actions SHALL выполнять обе проверки каскадного профиля реальным Xray, версия и SHA-256 которого закреплены в матрице тестов. Подготовка SHALL обходиться без секретов, плавающих версий, запросов к GitHub Releases API и зависимости от домашнего каталога разработчика.

#### Scenario: Clean runner validates profiles using the pinned binary

- **WHEN** `Suite Nonroot` запускается на чистом исполнителе
- **THEN** перед запуском набора проверяются SHA-256 артефакта и версия извлечённого Xray по матрице; путь к бинарнику передаётся явно через `GOWAVE_TEST_XRAY_BIN`
- **AND** обе проверки профиля выполняются, а ошибка подготовки или пропуск любой из них не позволяет заданию завершиться успешно.

#### Scenario: Local compiler checks work without Xray

- **WHEN** локально запускается набор без явно заданного `GOWAVE_TEST_XRAY_BIN`
- **THEN** проверки компилятора выполняются без Xray, а две проверки реальным ядром явно сообщают причину пропуска
- **AND** если путь задан, но бинарник отсутствует или не запускается, это ошибка настройки, а не пропуск.
