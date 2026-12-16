# Spec Delta

## MODIFIED Requirements

### Requirement: Independent Panel and Node Backup Scopes
Резервное копирование SHALL сохранять отдельные области Панели и ноды в Format v1. Панель сохраняет БД и доступное управляемое состояние; нода — обязательный `.env` и опциональные установленные `.dat`. Новые геофайлы не становятся обязательными членами старых архивов.

#### Scenario: Panel backup creation
- **GIVEN** работающая Панель с SQLite и сертификатами
- **WHEN** выполняется `gowave-backup.sh backup --type panel`
- **THEN** архив содержит БД с CA/JWT, `.env`, конфигурацию NGINX, сертификаты и state при его наличии, но не удалённые геоданные.

#### Scenario: Node backup creation
- **GIVEN** действующая нода
- **WHEN** выполняется `gowave-backup.sh backup --type node`
- **THEN** `.env` с SECRET_KEY обязателен, geosite.dat/geoip.dat включаются при наличии, для управляемой пары сохраняется локальный манифест выпуска. Снимок согласуется с локальной блокировкой таймера; незавершённое обновление требует восстановления до создания снимка.

## ADDED Requirements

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
