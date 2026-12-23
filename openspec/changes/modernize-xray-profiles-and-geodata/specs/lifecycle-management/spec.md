## MODIFIED Requirements

### Requirement: Granular CLI & Interactive Management Interface
Скрипт `gowave-auto.sh` SHALL предоставлять команды и меню для `install`, `channel`, `node`, `cascade`, `status`, `health`, `domain-change`, `backup`, `restore`, `uninstall`, а также `routing status|set|disable`. Изменяющие команды маршрутизации требуют root до общей блокировки; чтение статуса без root не раскрывает секретов.

#### Scenario: Status and diagnostics inspection
- **WHEN** на действующей установке выполняется `gowave-auto.sh status`
- **THEN** отображаются службы и слушатели Панели (:3000), ноды (:3002 с изоляцией UFW), Xray, NGINX и сроки сертификатов, а также выбранные серверные политики, незавершённое применение и сводки состояния активных Cascade.

#### Scenario: Explicit routing commands have predictable results
- **WHEN** выполняется `routing set <node> --preset off|RU|CN|IR [--rules-file <path>] [--yes]`, `routing disable <node> [--yes]` или `routing status <node> [--json]`
- **THEN** успех имеет код 0, неверные аргументы — 2, ошибка доступа или применения — 1; без TTY вопросов нет. `--yes` не обходит проверки; JSON статуса не содержит секретов.

### Requirement: Mutating subcommands require root before the first mutation
Скрипт SHALL требовать root для install, node add/rollback/remove/reapply, channel, domain-change, uninstall, recover и routing set/disable до блокировки и изменений. Неверные аргументы дают код 2 раньше проверки root; отказ привилегий — код 1 с root, sudo и su -. Команды чтения не требуют root; backup/restore сохраняют собственную проверку.

#### Scenario: A mutating command names the supported routes
- **WHEN** неroot запускает изменяющую команду с полными аргументами, включая routing set/disable
- **THEN** код 1 называет root, sudo и su -.

#### Scenario: The refusal happens before any host change
- **WHEN** недостаточно привилегий
- **THEN** до отказа нет блокировки, записи, установки пакетов или действий служб.

#### Scenario: The argument contract still answers first
- **WHEN** без TTY запускается неполная команда install или routing либо удалённая `routing refresh-data` с `--release` или без него
- **THEN** код 2 сообщает неверные аргументы до проверки root, без записи, захвата блокировки и вызова SSH.

#### Scenario: Read-only commands stay available without root
- **WHEN** неroot запускает status, health, node list или routing status при читаемом состоянии
- **THEN** отказа привилегий нет.

#### Scenario: Backup and restore keep their own privilege handling
- **WHEN** запускается backup или restore
- **THEN** эта проверка не подменяет собственную проверку backup-скрипта.

### Requirement: Geodata refresh is scheduled and recoverable
После перехода ноды Xray SHALL самостоятельно загружать XTLS GeoIP Lite и Loyalsoldier GeoSite раз в сутки по `geodata.cron` с `assets` через существующий выход своего профиля. Обновление не требует перезапуска. SHA-256 обязателен при первой поставке и для резервных копий. Суточная HTTPS-загрузка не включает отдельной сверки опубликованного SHA-256. Собственный обновлятор, его служба, таймер и ручная команда удаляются.

#### Scenario: The node updates independently of Panel access
- **WHEN** наступает назначенная минута UTC
- **THEN** Xray получает обе базы без SSH и Панели. Расписание стабильно по UUID и группе зависимости от магистрали. Явное отключение сохраняется при обслуживании. Панель без ноды не обновляет базы.

#### Scenario: First activation is separate from dataset refresh
- **WHEN** оператор впервые переводит действующую ноду через `node reapply`
- **THEN** возможный перерыв при применении профиля показан до согласия; старый таймер и новая загрузка не работают одновременно. После перехода обе базы применяются без смены PID ядра или перезапуска Панели.

#### Scenario: Legacy profiles are migrated before refresh
- **WHEN** старый профиль переводят на встроенное обновление
- **THEN** завершают незакрытую операцию старого исполнителя до перехода и сохраняют прежний выбор отключения. `routing refresh-data` и `--release` не предлагаются и не запускают загрузку ни до, ни после перехода. Устаревший вызов завершается с ненулевым кодом без записи.

#### Scenario: An invalid candidate leaves the old route intact
- **WHEN** источник недоступен, загрузка прервана либо ядро отклоняет данные
- **THEN** рабочая пара и трафик сохраняются без замены поставщика, переключения на другой путь или перезапуска. Следующая попытка штатная. При неверном стартовом SHA-256 кандидат не активируется; при повторном запуске обновлённые файлы не приравниваются к повреждённым из-за отличия от стартовых.

#### Scenario: Failed reload restores both data files
- **WHEN** один реестр не смог применить данные после замены файлов
- **THEN** проверяются возврат обоих прежних файлов и фактическое поведение обоих реестров; неподтверждённое восстановление остаётся незавершённым, даже если файлы возвращены.

#### Scenario: Status names the committed release
- **WHEN** оператор читает `routing status`
- **THEN** по каждому источнику отдельно показаны известные выпуск, дата, хеши и границы проверки, расписание UTC, маршрут, отключение или незавершённое восстановление. Время записи не выдаётся за выпуск или успешное применение. Без чтения ноды текущие данные не подтверждены.

#### Scenario: Выход из собственного профиля
- **WHEN** формируется конфигурация обычной, входной или выходной ноды
- **THEN** `geodata.outbound` совпадает с тегом выбранной исходящей магистрали, а при отсутствии подходящей магистрали в топологии — с разрешённым `DIRECT` этой ноды. Нельзя выбрать BLOCK, API, отсутствующий тег или цикл. Если нет допустимого выхода, создание ноды не завершается успешно. Отдельный прокси не создаётся.

### Requirement: Routing status and SSH access are explicit
Команды SHALL различать нечитаемое состояние и off. Routing status возвращает 1 при нечитаемых state/journal; общий status сообщает ограничение. Для удалённых set/disable обязателен доверенный SSH с user/port/key либо агентом; без доступа профиль не меняется. JSON rules-file использует camelCase-списки с сохранением пропущенных ключей.

#### Scenario: Disable requires target verification too
- **WHEN** SSH недоступен при отключении удалённой политики
- **THEN** команда отказывает до PATCH без ложного успеха.

#### Scenario: Unreadable state never appears disabled
- **WHEN** неroot не может прочитать state или журнал
- **THEN** routing status выдаёт ошибку, а не off; права 0600 не ослабляются.

#### Scenario: Interrupted remote rollback remains pending
- **WHEN** boot-recovery вернул профиль через API, но не может проверить удалённую ноду
- **THEN** её rollback_sides остаётся pending, конфликтующие изменения блокируются и активный снимок не удаляется.
