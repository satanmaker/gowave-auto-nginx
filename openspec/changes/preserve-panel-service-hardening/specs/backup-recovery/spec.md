## MODIFIED Requirements

### Requirement: Persistent Pre-Restore Recovery Snapshotting
The restore subsystem SHALL create a persistent recovery snapshot of current host state in `/var/lib/gowave-auto-nginx/recovery/restore-<timestamp>/` before modifying any files, tracking operations in `journal.json` across states `PREPARED`, `APPLYING`, `VERIFYING`, `COMMITTED`, and rolling back upon verification failure. A Panel rollback with service startup SHALL require verified restoration of the previous data, service availability and isolation before `ROLLED_BACK`.

#### Scenario: Transactional restore lifecycle and automatic rollback
- **GIVEN** a Panel archive passed to `gowave-backup.sh restore <archive>`
- **WHEN** restore execution begins
- **THEN** it validates archive integrity, runs `PRAGMA integrity_check` on the staged database before stopping services or modifying host files, stops `gowave.service` to prevent dirty WAL mutations, captures a pre-restore snapshot via `sqlite_online_backup`, transitions `journal.json` to `APPLYING`, atomically replaces files using temporary `.restoring` siblings and fsync, deletes obsolete WAL/SHM files, restores NGINX configs and Let's Encrypt certificates, publishes the database with permissions `0600 gowave:gowave`, transitions to `VERIFYING`, starts the service, and verifies HTTP health and running service isolation before `COMMITTED`, without replacing any other required verification
- **AND** if verification fails, it transitions to `ROLLBACK_REQUIRED`, restores files from the pre-restore snapshot, publishes the database as `0600 gowave:gowave` before restarting the service and exits non-zero; it marks the journal `ROLLED_BACK` only after confirming the previous data, availability and isolation of the restarted Panel, otherwise retaining `ROLLBACK_REQUIRED` and the snapshot

#### Scenario: Остановка Панели до завершения снимка
- **GIVEN** Панель остановлена, а файлы из архива ещё не применялись
- **WHEN** создание снимка завершается ошибкой
- **THEN** восстановление завершается ненулевым кодом без применения неполного снимка; запуск прежней Панели требует подтверждения прав БД, доступности и защиты службы
- **AND** при неподтверждённом возврате сохраняется диагностика для ручного восстановления; неполный снимок не допускается к автоматическому откату

#### Scenario: Older Format v1 backup restores with owner-only database access
- **GIVEN** an otherwise valid Format v1 Panel archive whose database manifest entry or member uses the old `0640` mode
- **WHEN** the archive is restored successfully
- **THEN** the live database is `0600 gowave:gowave` before Panel startup; neither the archive mode nor the archive owner controls the live permissions

## ADDED Requirements

### Requirement: Восстановление данных Панели подтверждает изоляцию службы

На сервере панели в режимах «Всё на одном сервере» и «Только панель» восстановление `panel` SHALL перед `COMMITTED` и после отката с запуском Панели отдельно проверять доступность и защиту нового экземпляра по правилам `lifecycle-management`. Восстановление SHALL NOT переносить настройки systemd из архива, заменять дополнения оператора или требовать Панель для области `node`.

#### Scenario: Восстановление после обновления из Панели

- **WHEN** после штатного обновления восстанавливается допустимый архив Панели, а `ReadWritePaths` повторяет только разрешённый каталог
- **THEN** при исправной службе, подтверждённой изоляции и остальных успешных проверках журнал достигает `COMMITTED`; отдельно видны результаты проверки HTTP и защиты, дополнения службы неизменны

#### Scenario: Доступная Панель не проходит проверку защиты

- **WHEN** в `VERIFYING` восстановленная Панель отвечает, но изоляция нарушена или не подтверждена
- **THEN** вместо `COMMITTED` следует `ROLLBACK_REQUIRED` и возврат снимка по правилам `Persistent Pre-Restore Recovery Snapshotting`; команда завершается ненулевым кодом с причиной

#### Scenario: Права возвращённой БД проверены до запуска Панели

- **GIVEN** восстановление Панели возвращает снимок после отказа проверки
- **WHEN** рабочая БД публикуется для запуска прежней Панели
- **THEN** до запуска подтверждены обычный файл без перехода по ссылке и `0600 gowave:gowave` независимо от режима снимка; при невозможности назначить или подтвердить эти права Панель не запускается, сохраняются `ROLLBACK_REQUIRED` и снимок

#### Scenario: Проверка защиты недоступна до применения архива

- **WHEN** для восстановления `panel` невозможно загрузить общий модуль проверки
- **THEN** команда завершается ненулевым кодом с причиной до остановки служб и изменения восстанавливаемых данных, не объявляя успешное восстановление

#### Scenario: Конфликт сохраняется после возврата снимка

- **WHEN** после отката с перезапуском Панели не подтверждены прежние данные, доступность или защита службы
- **THEN** сохраняются журнал `ROLLBACK_REQUIRED` и снимок, оператор видит причину без секретов; повторного автоматического отката внутри той же операции и сообщения об успешном восстановлении нет

#### Scenario: Восстановление ноды без Панели

- **WHEN** восстанавливается только нода на сервере без `gowave.service`
- **THEN** отсутствие службы Панели не препятствует восстановлению и не выдаётся за подтверждение её защиты
