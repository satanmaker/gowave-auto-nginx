# backup-recovery Specification

## Purpose

Provides verified, portable Backup and Restore operations for GoWave databases, certificates, configurations, and state with Online Backup API consistency, path-traversal defenses, and persistent recovery storage.

## Requirements

### Requirement: GoWave Auto NGINX Backup Format v1
The backup subsystem SHALL generate a private gzip-compressed tar archive designated as Format Version 1 containing application databases, configurations, certificates, and manifest `meta.json`, protected by root-only permissions (`0600`).

#### Scenario: Unencrypted archive creation with explicit status
- **GIVEN** a running GoWave Panel or Node
- **WHEN** a backup operation is executed
- **THEN** an archive is generated with `meta.json` (format version 1) and `files/` directory, file permissions are set to `0600`, and the CLI explicitly outputs that the archive is unencrypted.

### Requirement: Transactional SQLite Consistency via Online Backup API
The backup subsystem SHALL use the SQLite Online Backup API under the unprivileged service account to capture transactionally consistent snapshots during concurrent writes. The manifest SHALL record the observed mode and ownership of the staged database snapshot, not of the source database.

#### Scenario: Database backup during active write transactions
- **GIVEN** an active GoWave Panel with continuous read and write queries
- **WHEN** backup creation executes
- **THEN** SQLite integrity check and WAL checkpoint run under `gowave` privileges, root pre-creates the temporary SQLite backup file with mode `0640` and ownership `gowave:gowave`, and the service account creates the snapshot through the SQLite Online Backup API
- **AND** the database is moved to the snapshot destination with mode `0600`, passes integrity verification before archive compression, and its manifest entry agrees with the database member's mode and ownership, independent of the source database mode

### Requirement: Independent Panel and Node Backup Scopes
Резервное копирование SHALL сохранять отдельные области Панели и ноды в Format v1. Панель сохраняет БД и доступное управляемое состояние, но не раздельные служебные учётные данные (`credentials.env`) и памятку входа (`/root/gowave-credentials.txt`); восстановление их не заменяет. Нода — обязательный `.env` и опциональные установленные `.dat`. Старые архивы без геоданных остаются допустимыми.

#### Scenario: Panel backup creation
- **WHEN** для работающей Панели с SQLite и сертификатами выполняется `gowave-backup.sh backup --type panel`
- **THEN** архив содержит БД с CA/JWT, `.env`, конфигурацию NGINX, сертификаты и state при наличии, но не удалённые геоданные. Раздельные `credentials.env` и `/root/gowave-credentials.txt` в архив не входят.

#### Scenario: Node backup creation
- **WHEN** выполняется `gowave-backup.sh backup --type node`
- **THEN** обязателен `.env` с SECRET_KEY. При наличии сохраняются геофайлы и достоверные метаданные отдельно для каждого поставщика. До завершения перехода учитывать незавершённый журнал и блокировку старого исполнителя, после перехода не требовать его установки. При восстановлении проверять SHA-256 архива и его файлов, не сравнивать обновлённые базы с хешами стартовых выпусков. Для Xray одна блокировка установщика не считается доказательством согласованности пары.

#### Scenario: Два поставщика в одном разрешённом манифесте
- **WHEN** подтверждённая пара включена в архив Format v1
- **THEN** используется только прежний путь `opt/gowave-node/geodata-manifest.json`, без новых файлов. Для новой схемы `schemaVersion: 2` обязательны объекты `geoip` и `geosite` с полями `source`, `release` (непустая строка или `null`, если неизвестен) и `sha256` сохранённых байтов. Допустимы соответственно `XTLS/Xray-rules-dat` и `Loyalsoldier/v2ray-rules-dat`.
- **AND** старый формат с едиными `source`, `release`, `geoipSha256`, `geositeSha256` проверяется по прежним правилам. Смешанные схемы, неизвестная версия, манифест без пары или несовпадение хеша отклоняются до записи. Отсутствие манифеста не подтверждает происхождение и не включает расписание автоматически.

#### Scenario: Замена во время снимка
- **WHEN** во время копирования Xray заменяет файлы или согласованность не удалось доказать
- **THEN** не публикуется смешанный архив; допустим ограниченный повтор либо явный отказ. Проверяется SHA-256 фактически сохранённых байтов, включая служебный префикс Xray, отдельно от опубликованных хешей. Восстановление проверяет обе базы и профиль, не запускает двух исполнителей и сохраняет прежнее отключение расписания.

### Requirement: 15-Point Archive Preflight Security Validation
The restore subsystem SHALL inspect tarball headers using a dedicated Python preflight validator before extraction, rejecting malicious archives containing traversal attacks, paths outside managed roots, SUID binaries, or resource exhaustion vectors.

#### Scenario: Rejection of path traversal and unmanaged root paths
- **GIVEN** a malformed archive containing path members with `..`, leading `/`, or paths outside the strict file allowlist (or containing `renewal-hooks/`, `modules-enabled/`, `.service.d/`, shell scripts, or binaries)
- **WHEN** restore preflight validation is performed
- **THEN** the archive is rejected before extraction, and no host filesystem state is modified.

#### Scenario: Rejection of symlinks escaping managed roots
- **GIVEN** an archive containing symbolic links
- **WHEN** restore preflight validation is performed
- **THEN** relative symlinks resolving within the archive boundary (such as Certbot relative symlinks `../../archive/domain/fullchain1.pem` matching allowlist) are explicitly permitted, while absolute symlinks or relative symlinks escaping `files/` (e.g. `../../../../etc/shadow`) are strictly rejected before extraction.

#### Scenario: Decompression bomb and device node protection
- **GIVEN** an archive containing character/block devices, FIFOs, more than 5,000 files, or an unpacked size exceeding 1 GB
- **WHEN** restore preflight validation is performed
- **THEN** the validator aborts restore with an informative error.

#### Scenario: SUID and SGID stripping on restoration
- **GIVEN** an archive containing files with SUID or SGID permission bits
- **WHEN** restore extraction proceeds
- **THEN** the validator clears SUID/SGID bits (`04000`, `02000`) and enforces managed permissions on destination paths.

### Requirement: Persistent Pre-Restore Recovery Snapshotting
The restore subsystem SHALL create a persistent recovery snapshot of current host state in `/var/lib/gowave-auto-nginx/recovery/restore-<timestamp>/` before modifying any files, tracking operations in `journal.json` across states `PREPARED`, `APPLYING`, `VERIFYING`, `COMMITTED`, and rolling back upon verification failure.

#### Scenario: Transactional restore lifecycle and automatic rollback
- **GIVEN** an archive passed to `gowave-backup.sh restore <archive>`
- **WHEN** restore execution begins
- **THEN** it validates archive integrity, runs `PRAGMA integrity_check` on the staged database before stopping services or modifying host files, stops `gowave.service` to prevent dirty WAL mutations, captures a pre-restore snapshot via `sqlite_online_backup`, transitions `journal.json` to `APPLYING`, atomically replaces files using temporary `.restoring` siblings and fsync, deletes obsolete WAL/SHM files, restores NGINX configs and Let's Encrypt certificates, publishes the database with permissions `0600 gowave:gowave`, transitions to `VERIFYING`, starts the service, and verifies health via HTTP probe; if health verification fails, it transitions to `ROLLBACK_REQUIRED`, restores files from the pre-restore snapshot, restarts the service, marks journal `ROLLED_BACK`, and exits non-zero.

#### Scenario: Older Format v1 backup restores with owner-only database access
- **GIVEN** an otherwise valid Format v1 Panel archive whose database manifest entry or member uses the old `0640` mode
- **WHEN** the archive is restored successfully
- **THEN** the live database is `0600 gowave:gowave` before Panel startup; neither the archive mode nor the archive owner controls the live permissions

### Requirement: Operator-controlled values reach executed code as arguments

A script SHALL pass values that came from arguments or the environment to an interpreter through positional arguments or the environment, and SHALL NOT interpolate them into the source of a `python3 -c`, `bash -c` or similar program.

#### Scenario: A quote in a path is data, not code

- **GIVEN** a backup target path containing a single quote and a newline
- **WHEN** the backup runs
- **THEN** the path is used as a value, the backup completes or fails on its own terms, and no part of the path is executed

#### Scenario: An injection payload does not run

- **GIVEN** a `GOWAVE_DIR` or `RECOVERY_STORE` value that contains a shell or Python payload
- **WHEN** a backup or prune step runs
- **THEN** the payload is treated as a literal path and the command does not execute it

### Requirement: Backup refuses an archive missing a required member

Backup creation SHALL verify the required-member list for its type before publishing an archive, SHALL exit non-zero and SHALL print no success line when a member is absent.

#### Scenario: Panel backup without its database

- **GIVEN** a panel backup whose `gowave.db` is absent
- **WHEN** `gowave-backup.sh backup --type panel` runs
- **THEN** it fails with a message naming the missing member, publishes no archive and prints no success line

#### Scenario: Node backup without its environment file

- **GIVEN** a node backup whose `/opt/gowave-node/.env` is absent
- **WHEN** a node backup runs
- **THEN** it fails with a message naming the missing member and publishes nothing

#### Scenario: A complete backup still succeeds

- **GIVEN** a panel or node backup whose required member exists
- **WHEN** the backup completes
- **THEN** the archive is published, mode `0600`, and a success line names it

### Requirement: Restore changes only what the archive owns

Restore SHALL replace only allowlisted archive members and SHALL NOT delete a managed file the archive cannot restore. When a file outside the allowlist is preserved or removed, the restore report SHALL name it.

#### Scenario: Bootstrap vhost survives a restore

- **GIVEN** a host carrying `/etc/nginx/conf.d/00-bootstrap-acme.conf` and a panel archive that cannot contain it
- **WHEN** the archive is restored
- **THEN** the bootstrap vhost is still present after the restore, the restore report names it as preserved, and NGINX reloads successfully

#### Scenario: Restore reports the files it changed

- **WHEN** a restore completes
- **THEN** its report lists the members it replaced and every managed file it preserved or removed outside the archive

### Requirement: Restore preserves the archived Hysteria2 state
Format v1 backup and restore SHALL preserve managed Hysteria2 state within each supported scope. Any Hysteria2-specific archive member SHALL be optional for legacy archives. Restore SHALL NOT infer Hysteria2 from the defaults for newly provisioned nodes or accept inconsistent Hysteria2 state as successful recovery.

#### Scenario: An enabled deployment is restored
- **WHEN** the supported Panel and applicable Node restore scopes are restored to their intended deployment
- **THEN** the restored profile, Host, squad and Node associations retain the recorded Hysteria2 identity; the owning node uses its selected primary certificate and owned UDP rule and accepts a validated client connection. No private key is made more broadly readable.

#### Scenario: A legacy archive without Hysteria2 remains valid
- **WHEN** an otherwise valid Format v1 archive has no Hysteria2 state
- **THEN** it passes archive preflight and restores without creating a Hysteria2 endpoint or UDP allowance from the current installer defaults. Restore remains limited to resources owned by its scope.

### Requirement: Restore validates only dependencies available in its scope
Preflight SHALL разделять panel и node. Panel проверяет БД и итоговый state; локальные геозависимости проверяет только для локальной ноды AIO. Node проверяет присутствующие геофайлы без БД/state Панели. Удалённая готовность не объявляется доказанной по локальным данным.

#### Scenario: Legacy archive without geographic dependencies remains valid
- **WHEN** node-архив не содержит `.dat`
- **THEN** прежние геоданные сохраняются; БД Панели не запрашивается и совместимость её профиля не выдумывается.

#### Scenario: Missing required assets refuse before service stop
- **WHEN** panel restore на AIO требует отсутствующие локальные геоданные
- **THEN** отказ происходит до остановки служб с указанием сначала восстановить node scope или доставить данные.

#### Scenario: Panel only does not require remote assets locally
- **WHEN** восстанавливается Панель с удалёнными нодами
- **THEN** отсутствие их `.dat` на сервере Панели не вызывает отказ; выводится предупреждение о непроверенной готовности удалённых нод.

#### Scenario: Database without archived state uses explicit precedence
- **WHEN** архив не содержит state
- **THEN** сохраняемый state сверяется с архивной БД; при отсутствии обоих state проверяется структура БД без выдуманной политики. Несогласованные ссылки сохраняемого state отклоняются до остановки.

#### Scenario: Node rollback restores geodata presence as well as contents
- **WHEN** node restore не завершён
- **THEN** откат возвращает прежние `.env` и `.dat`, включая удаление привнесённых геофайлов, если раньше их не было.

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
