## MODIFIED Requirements

### Requirement: Safe Channel Switching Between Stable and Dev Releases
The manager SHALL provide a dedicated command `gowave-auto.sh channel [stable|dev]` supporting transitions between Stable and Dev release channels with automated pre-switch snapshotting, schema migration guardrails, health and isolation checks, and rollback on failure. The command SHALL NOT fetch or replace release assets: it records the channel the Panel reads at startup and restarts it, and installing a different release remains the job of `gowave-auto.sh update`.

#### Scenario: Switch from Stable to Dev channel
- **GIVEN** an active GoWave installation currently tracking the `stable` channel
- **WHEN** `gowave-auto.sh channel dev` is executed
- **THEN** the manager captures a recovery snapshot in `/var/lib/gowave-auto-nginx/recovery/update-<timestamp>/` (SQLite Online Backup of the database plus the Panel binary, the frontend tree, `.env`, `state.json`, and the `/etc/nginx` and `/etc/letsencrypt` trees), writes the `APPLYING` journal, updates `GOWAVE_CHANNEL=dev` in `/opt/gowave/.env`, restarts `gowave.service`, confirms health via `GET http://127.0.0.1:3000/api/system/health` within 30 seconds, confirms isolation of the same running Panel and all other required checks, marks the journal `COMMITTED`, prunes old snapshots, and exits with code 0.

#### Scenario: Repeating the command for the current channel is a no-op
- **GIVEN** an active GoWave installation already tracking the requested channel
- **WHEN** `gowave-auto.sh channel <current channel>` is executed
- **THEN** the manager reports `GoWave is already on channel '<channel>'.` and exits with code 0 without taking a snapshot, rewriting `.env`, or restarting the service.

#### Scenario: Switch from Dev to Stable channel with snapshot and confirmation
- **GIVEN** an active GoWave installation currently tracking the `dev` channel
- **WHEN** `gowave-auto.sh channel stable` is executed without `--force`
- **THEN** the manager displays an explicit warning that Dev database migrations cannot be automatically rolled back to an older Stable release, exits with code 1 without snapshotting, rewriting `.env`, or restarting the service, and only a repeated invocation with `--force` captures the recovery snapshot, applies the stable channel label, restarts the service, and verifies service health and running Panel isolation before committing.

#### Scenario: Channel switch failure and automatic rollback
- **GIVEN** a channel switch operation where the restarted Panel does not become active, its healthcheck fails or its isolation is violated or cannot be confirmed
- **WHEN** `systemctl restart gowave.service` fails, the healthcheck times out after 30 seconds or verification of the running Panel fails
- **THEN** the manager records `ROLLBACK_REQUIRED`, restores the previous binary, SQLite database, frontend tree, `.env`, `state.json`, and the NGINX and ACME state from the pre-switch snapshot, restarts the service and exits with code 1
- **AND** it marks the journal `ROLLED_BACK` only after confirming the previous data, availability and isolation of the restarted Panel; otherwise it retains `ROLLBACK_REQUIRED` and the snapshot for boot recovery, without repeating automatic rollback in the same operation

## ADDED Requirements

### Requirement: Равнозначные разрешения записи службы Панели

На сервере панели в режимах «Всё на одном сервере» и «Только панель» проверка SHALL принимать в `ReadWritePaths` только непустой набор точных повторов управляемого каталога Панели. Допуск повторов не отменяет остальных требований установки к службе, каталогу запросов и БД. Настройки оператора SHALL сохраняться даже при конфликте.

#### Scenario: Возобновление после штатного обновления

- **GIVEN** помощник обновления из Панели сменил работающий выпуск, а дополнение GoWave повторило `/opt/gowave` из основной службы
- **WHEN** оператор возобновляет установку с проверенной контрольной точки Панели
- **THEN** при выполнении остальных условий `Panel service policy established at installation` повтор `/opt/gowave` не препятствует продолжению работы и не меняет файлы службы, дополнения и `InvocationID`
- **AND** такой повтор не считается изменением входных данных или действующей политики для сценария `A rerun keeps the policy and the data mode`

#### Scenario: Разрешённый путь не скрывает расширения прав

- **WHEN** при возобновлении список наряду с повторами содержит `/opt` или иной посторонний путь, пуст либо не поддаётся однозначному чтению
- **THEN** действует сценарий `Resume does not restart an unverified Panel` с обязательным указанием `ReadWritePaths` и сохранением дополнений оператора без изменений
- **AND** явная установка не объявляет успех при сохраняющемся конфликте и не удаляет дополнения оператора или GoWave

### Requirement: Изоляция запущенной Панели оценивается отдельно от доступности

В обоих режимах Панели `health` SHALL показывать состояние изоляции отдельно от прежнего результата доступности и его кода выхода. Установка, её возобновление, смена канала, восстановление Панели и откат этих транзакций с запуском Панели SHALL требовать обоих подтверждений. Неизвестное состояние защиты не считается подтверждением. Новое требование к транзакциям не распространяется на `domain-change` и `component_update`.

#### Scenario: Доступный сервис с ослабленной защитой

- **WHEN** после обновления из Панели все проверяемые службы доступны, но работающая Панель имеет дополнительное разрешение записи
- **THEN** `health` сообщает об исправной доступности и отдельно о нарушении с указанием причины; код доступности остаётся нулевым, общего заявления о подтверждённой защите нет

#### Scenario: Недостаточно сведений о процессе

- **WHEN** невозможно прочитать обязательное свойство systemd или состояние процесса либо экземпляр сменился во время измерения
- **THEN** изоляция обозначается как неподтверждённая с указанием недостающего свидетельства; ни ответ HTTP, ни изменённый на диске файл службы этого не заменяют

#### Scenario: Защита подтверждена только для действующего запуска

- **WHEN** после обновления проверяется доступная Панель
- **THEN** подтверждение требует политики установки, обоих наборов `CapabilityBoundingSet` и `AmbientCapabilities` только с `CAP_NET_BIND_SERVICE`, штатного `/run/gowave` и БД `0600 gowave:gowave`
- **AND** для одного работающего экземпляра подтверждены пользователь и группа `gowave`, маска `0077`, запрет новых привилегий и доступ к `/etc` только для чтения; перезагрузка настроек systemd без смены более привилегированного процесса не скрывает нарушение

#### Scenario: Штатные и дополнительные монтирования различаются

- **WHEN** сверяются загруженные свойства systemd и монтирования работающего процесса
- **THEN** штатные частные и служебные монтирования с подтверждёнными границами не считаются дополнительным разрешением записи на сервере; дополнительный доступ к файловой системе сервера вне разрешённых точек означает нарушение, а невозможность установить границы доступа — неподтверждённую защиту
- **AND** добавление пути в загруженную декларацию не расширяет разрешённое политикой проекта множество путей

#### Scenario: Прежнее расширение доступа остаётся после перечитывания настроек

- **WHEN** дополнительное разрешение удалено из настроек и выполнен `daemon-reload`, но прежний процесс сохранил доступ для записи за пределами штатных точек
- **THEN** действующее расширение доступа выявляется независимо от исправленных свойств systemd; для возобновления установки, смены канала и восстановления это не является подтверждением защиты

#### Scenario: Раннее восстановление только файлов

- **WHEN** `recover --boot-files` возвращает файлы до запуска Панели
- **THEN** ранняя служба сохраняет предусмотренный сценарием `Interrupted update recovery after reboot` переход в `ROLLED_BACK` только для успешно завершённой файловой части и не ждёт запуска Панели
- **AND** для соответствующего возврата файлов `recover --boot-provision` после запуска отдельно сообщает о доступности и защите Панели с причиной отказа, не повторяет файловый откат и не препятствует предусмотренной очистке незавершённого предоставления доступа
