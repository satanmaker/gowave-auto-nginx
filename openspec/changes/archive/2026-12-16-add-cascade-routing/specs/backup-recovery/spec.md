# Spec Delta

## ADDED Requirements

### Requirement: Format v1 Node Backup and Restore preserve optional geodata assets
Format v1 `node` backups SHALL optionally include `/opt/gowave-node/geosite.dat` and `/opt/gowave-node/geoip.dat` in `NODE_ALLOWLIST_PATTERNS` and pre-restore snapshots under the mutation lock, while keeping legacy `.env`-only node archives valid.

#### Scenario: Node backup and restore retain geodata assets cleanly
- **WHEN** a Format v1 `node` backup containing `opt/gowave-node/.env` and optional `geosite.dat`/`geoip.dat` is restored (or a legacy `.env`-only backup is restored)
- **THEN** создание архива включает имеющиеся геоданные; перед восстановлением фиксируются содержимое или отсутствие каждого заменяемого файла, под блокировкой устанавливаются файлы из архива, а при откате возвращаются прежние файлы и удаляются только добавленные восстановлением. Архив только с `.env` остаётся допустимым и не затрагивает геоданные.

### Requirement: Format v1 Panel Restore runs fail-closed Cascade preflight before startup
Восстановление Панели SHALL до остановки служб проверить итоговую пару БД и `state.json`, включая граф, метки, активные входы, пользователей, группы, Host, магистрали и разрешения. Несовместимость или неподдерживаемая схема БД при проверке каскадов приводит к отказу без изменения действующей установки.

#### Scenario: Archive without state cannot leave incompatible live links
- **WHEN** в архиве нет `state.json`, а действующее состояние содержит каскады или зарезервированные метки
- **THEN** проверяется архивная БД вместе с сохраняемым действующим состоянием; несовместимая пара отклоняется до остановки служб.

#### Scenario: Restore does not recycle exposed route markers
- **WHEN** архив предшествует публикации или удалению каскада
- **THEN** проверка учитывает метки из архивного и действующего состояния. Восстановление отклоняется до остановки служб, если итоговый профиль разрешит выведенной метке прямой выход или другую магистраль, возобновит выведенную связь либо не сохранит резервирование.
