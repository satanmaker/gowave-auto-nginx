## MODIFIED Requirements

### Requirement: Setup Wizard configures optional M x N Cascade routing cleanly
После настройки нод Мастер настройки SHALL позволять интерактивно добавить 1..N каскадов, выбирая локальный или удалённый вход, отдельный выход и набор подключений (`cascade+direct-exit` по умолчанию, `cascade-only` или `custom`); доступны обход и свои правила. Общий доступ требует отдельного согласия. Применение идёт через API Панели с автоматической проверкой маршрута без ручных переменных пробы и без сохранения временных ключей SSH; без терминала вопросов нет.

#### Scenario: Choosing the local Entry shows a warning without blocking
- **WHEN** оператор выбирает входную ноду на сервере Панели
- **THEN** Мастер настройки показывает предупреждение из `cascade-routing` и позволяет продолжить настройку.

#### Scenario: Recommended defaults and review of effective route permissions
- **WHEN** the operator enables one or more Cascades in the Setup Wizard
- **THEN** по умолчанию выбран `cascade+direct-exit` (каскад и прямой выход без прямого входа), а в режиме `custom` прямой вход и прямой выход выбираются независимо; на установке с каскадами ноды вне каскадов получают прямой доступ для `default-user` автоматически. Выбранные пути каскадных нод добавляют записи только соответствующей группе и в защищённом режиме определяют её права. Перед применением установщик показывает все пары и итоговые права с учётом пересечения групп и режима входа.

#### Scenario: Non-terminal and secret-free draft behavior without SSH handoff hacks
- **WHEN** a draft containing planned Cascade answers is saved/resumed via `modules/deployment_state.py` or fed from a non-terminal stream (`! -t 0`), or when `cascade add` runs after `node add`
- **THEN** черновик хранит параметры каскада без секретов и `vlessUuid`; прежние черновики без каскадов читаются с исходной контрольной суммой. Неинтерактивный запуск не ждёт ввода, а `node add` отзывает временный ключ SSH до запуска `cascade add`.
- **AND** восстановление плана сохраняет подтверждённый выбор; без него общий доступ не включается.

#### Scenario: Fresh Wizard Cascade completes without manual probe setup
- **WHEN** оператор выполняет установку с запланированным каскадом через Мастер настройки на чистых серверах без каталога `/opt/gowave-auto-nginx-probe/` и без переменных `GOWAVE_PROBE_*`
- **THEN** регистрация локальной и удалённых нод фиксирует их исходящие IPv4-адреса, этап применения каскадов автоматически подготавливает закреплённый клиент и проверяет маршруты подписки `default-user`, включая HY2 TCP и маркированную UDP/443-доставку. Для защищённого входа сводка напоминает о `cascade reapply` после ручных правок пользователей или групп в Панели. Для общего входа поясняет, что пересборка не требуется, а скрытие записи не отзывает доступ.

## ADDED Requirements

### Requirement: Wizard requires explicit consent for each shared route
Мастер настройки SHALL запрашивать согласие на общий доступ отдельно от выбора состава подписки и получателя.

#### Scenario: Shared access is confirmed independently of subscription choices
- **WHEN** оператор планирует первый или очередной общий каскад
- **THEN** до применения Мастер показывает все затронутые направления, включая прямой выход, предупреждает о доступе уже допущенных клиентов по сохранённым записям и передаёт `--shared-access` только после явного согласия на эту связь. Отказ не публикует общий маршрут и не меняет режим существующих связей.
