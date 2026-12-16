# Spec Delta

## MODIFIED Requirements

### Requirement: Granular CLI & Interactive Management Interface
Скрипт `gowave-auto.sh` SHALL предоставлять команды и меню для `install`, `channel`, `node`, `status`, `health`, `domain-change`, `backup`, `restore`, `uninstall`, а также `routing status|set|disable|refresh-data`. Изменяющие команды маршрутизации требуют root до общей блокировки; чтение статуса без root не раскрывает секретов.

#### Scenario: Status and diagnostics inspection
- **GIVEN** действующая установка GoWave
- **WHEN** выполняется `gowave-auto.sh status`
- **THEN** отображаются службы и слушатели Панели (:3000), ноды (:3002 с изоляцией UFW), Xray, NGINX и сроки сертификатов, а также выбранные серверные политики и незавершённое применение.

#### Scenario: Explicit routing commands have predictable results
- **WHEN** выполняется `routing set <node> --preset off|RU|CN|IR [--rules-file <path>] [--yes]`, `routing disable <node> [--yes]`, `routing refresh-data <node> [--release <tag>] [--yes]` или `routing status <node> [--json]`
- **THEN** успех имеет код 0, неверные аргументы — 2, ошибка доступа или применения — 1; без TTY вопросов нет. `--yes` не обходит проверки; JSON статуса не содержит секретов.

### Requirement: Mutating subcommands require root before the first mutation
Скрипт SHALL требовать root для install, node add/rollback/remove/reapply, channel, domain-change, uninstall, recover и routing set/disable/refresh-data до lock и мутаций. Неверные аргументы дают код 2 раньше проверки root; отказ привилегий — код 1 с root, sudo и su -. Read-only команды не требуют root; backup/restore сохраняют собственную проверку.

#### Scenario: A mutating command names the supported routes
- **GIVEN** неroot и полные аргументы
- **WHEN** запускается изменяющая команда, включая routing set/disable/refresh-data
- **THEN** код 1 называет root, sudo и su -.

#### Scenario: The refusal happens before any host change
- **WHEN** недостаточно привилегий
- **THEN** до отказа нет lock, записи, установки пакетов или действий служб.

#### Scenario: The argument contract still answers first
- **WHEN** неroot запускает install или routing без полных аргументов и без TTY
- **THEN** код 2 сообщает неверные аргументы без отказа root.

#### Scenario: Read-only commands stay available without root
- **GIVEN** читаемое состояние
- **WHEN** неroot запускает status, health, node list или routing status
- **THEN** отказа привилегий нет.

#### Scenario: Backup and restore keep their own privilege handling
- **WHEN** запускается backup или restore
- **THEN** этот guard не подменяет собственную проверку backup-скрипта.

## ADDED Requirements

### Requirement: Geodata refresh is scheduled and recoverable
Нода SHALL раз в сутки обновлять оба `.dat` из одного именованного выпуска Loyalsoldier. `routing refresh-data <node> [--release <tag>] [--yes]` использует тот же локальный исполнитель. До замены проверяются SHA-256, категории и профиль. Xray перечитывает данные без перезапуска; успех требует подтверждения обеих баз.

#### Scenario: The node updates independently of Panel access
- **WHEN** расписание срабатывает на управляемой ноде с подтверждённым горячим перечитыванием
- **THEN** нода проверяет последний именованный стабильный выпуск без Панели и SSH, не понижая установленный выпуск. Таймер можно выключить; повторное обслуживание не включает его вопреки выбору оператора. Сервер только с Панелью таймер не получает.

#### Scenario: First activation is separate from dataset refresh
- **WHEN** действующая нода впервые получает профиль с `geodata.cron` через `node reapply`
- **THEN** возможно прерывание соединений из-за применения профиля на выбранной ноде, но дальнейшие обновления только файлов не перезапускают ни Xray, ни Панель.

#### Scenario: Legacy profiles are migrated before refresh
- **WHEN** выбранная нода ещё не использует управляемый стандарт с зарегистрированным выпуском
- **THEN** refresh не меняет профиль и файлы, а предлагает сначала выполнить `node reapply`.

#### Scenario: An invalid candidate leaves the old route intact
- **WHEN** источник недоступен, хеш не совпал, категория отсутствует или кандидат не прошёл проверку ядром
- **THEN** действующие файлы и маршрут не меняются; другой поставщик не подставляется.

#### Scenario: Failed reload restores both data files
- **WHEN** после установки пары перечитывание или проверка фактического применения не проходит
- **THEN** восстанавливаются прежние файлы и их метаданные; после перечитывания проверяется прежнее рабочее состояние. Без доступа для проверки откат остаётся незавершённым.

#### Scenario: Status names the committed release
- **WHEN** оператор читает `routing status`
- **THEN** видны сохранённые источник, выпуск, дата публикации, хеши и незавершённое восстановление; без чтения с ноды нет утверждения о текущих файлах. Точный уже применённый набор повторно не перезапускает ядро.

### Requirement: Routing status and SSH access are explicit
Команды SHALL различать нечитаемое состояние и off. Routing status возвращает 1 при нечитаемых state/journal; общий status сообщает ограничение. Для удалённых set/disable/refresh-data обязателен доверенный SSH с user/port/key либо агентом; без доступа профиль не меняется. JSON rules-file использует camelCase-списки с сохранением пропущенных ключей.

#### Scenario: Disable requires target verification too
- **WHEN** SSH недоступен при отключении удалённой политики
- **THEN** команда отказывает до PATCH без ложного успеха.

#### Scenario: Unreadable state never appears disabled
- **WHEN** неroot не может прочитать state или журнал
- **THEN** routing status выдаёт ошибку, а не off; права 0600 не ослабляются.

#### Scenario: Interrupted remote rollback remains pending
- **WHEN** boot-recovery вернул профиль через API, но не может проверить удалённую ноду
- **THEN** её rollback_sides остаётся pending, конфликтующие изменения блокируются и активный снимок не удаляется.


### Requirement: Lifecycle operations preserve node routing policy
Система SHALL хранить политику аддитивно в `state.json.serverRouting` по UUID ноды, включая локальную, и сохранять её при повторных `install`, `node add`, `node reapply`, смене домена, обновлении и смене канала. Несовместимая операция отказывает до изменений; отсутствие нового поля не означает выключение прежней политики.

#### Scenario: Repeated provisioning does not erase policy
- **WHEN** повторное развёртывание затрагивает ноду с управляемой политикой
- **THEN** её правила, ключи и связи сохраняются либо операция отказывает до мутации; стандартный профиль не затирает политику.

#### Scenario: Local node maintenance supports geodata
- **WHEN** обслуживается локальная нода с активной политикой
- **THEN** геоданные проверяются без отказа только из-за локального размещения; права и идентичность входов сохраняются.

### Requirement: Interrupted routing changes recover the previous route
Изменение политики SHALL регистрироваться как восстанавливаемая операция до первой мутации. Незавершённая операция хранит прежние профиль, состояние и геоданные; несовместимые мутации блокируются до сверки и восстановления. Успех требует чтения применённой конфигурации с ноды. Состояния SERVER_ROUTING_* восстанавливаются после старта Панели через boot-provision; недоступная удалённая сторона остаётся pending в rollback_sides.

#### Scenario: Crash between profile update and state commit
- **WHEN** процесс оборван после PATCH профиля, но до фиксации состояния
- **THEN** восстановление обнаруживает незавершённую операцию и возвращает проверенный прежний маршрут, а не стандартный безусловный DIRECT.
