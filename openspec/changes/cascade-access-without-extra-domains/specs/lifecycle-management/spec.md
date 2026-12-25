## MODIFIED Requirements

### Requirement: Interactive Cascade menu guides connection and recipient selection
Пункт интерактивного меню `cascade add` SHALL предлагать выбор режима, набора подключений каскадных нод и получателя: `default-user` по умолчанию (`[Y/n]`) либо клиентскую внутреннюю группу без служебных групп магистрали, выполнять автоматическую проверку маршрута и объяснять порядок изменения прав для выбранного режима. Список групп и `defaultUserId` SHALL получаться без записи в Панель.

#### Scenario: Menu cascade add grants default-user by default with chosen connections
- **WHEN** оператор выбирает в интерактивном меню `cascade` -> `add`, указывает входную и выходную ноды, выбирает набор подключений и подтверждает выдачу доступа `default-user` (`[Y/n]`)
- **THEN** скрипт передаёт в `cascade add` проверенный числовой идентификатор `default-user` (`--default-user-id`), выполняет автоматическую проверку маршрута и фиксирует защищённый каскад с непустым `compiled_member_ids`, а явно выбранный общий — без снимка членства.

#### Scenario: Menu cascade add allows choosing a client squad instead of default-user
- **WHEN** оператор отказывается выдавать доступ `default-user` в пункте меню `cascade add`
- **THEN** меню показывает список клиентских внутренних групп Панели без служебных групп магистрали с фактическим именем `GoWave Cascade Trunk Squad (<exit-name>)`, передаёт выбранную группу через `--squad` либо чисто отменяет операцию без изменений Панели при пустом выборе.

#### Scenario: Menu hides Trunk service squads from recipient choices
- **WHEN** в Панели существуют служебная группа `GoWave Cascade Trunk Squad (nl-1)` и клиентская группа `Default MVP Squad`
- **THEN** меню выводит только клиентскую группу, а выбор служебной группы магистрали через `--squad` отклоняется до мутаций.

#### Scenario: Ambiguous default-user refuses instead of falling back to a shared squad
- **WHEN** в `state.json` нет `defaultUserId`, а Панель не отдаёт единственную активную запись с именем `default-user`
- **THEN** меню не активирует каскад и сообщает причину, не подставляя `Default MVP Squad` или поиск по общей группе как запасной путь.

#### Scenario: Menu reminds operator about cascade reapply after Panel UI changes
- **WHEN** оператор открывает меню управления каскадами или завершает интерактивное добавление каскада
- **THEN** для защищённых входов интерфейс напоминает о `cascade reapply` после ручного изменения пользователей или групп в Панели. Для общих входов он поясняет, что пересборка не нужна, а снятие одной группы при сохранении допуска не блокирует старую запись.

#### Scenario: Menu requires separate consent for every shared route
- **WHEN** оператор выбирает общий доступ, в том числе для дополнительного выхода
- **THEN** до записи меню перечисляет направления, включая прямое, предупреждает о доступе всех клиентов входа даже по скрытым записям и запрашивает отдельное подтверждение `--shared-access`; без него общий маршрут не создаётся.

### Requirement: Cascade-aware node reapply, cascade reapply, channel switching, and binary updates
`node reapply` (backfilling pinned `.dat` assets and preserving REALITY keys), `cascade reapply`, `channel`, and in-panel binary updates (`gowave-update.service`) SHALL preserve `state.json` Cascade bindings and Entry `BLOCK`-first routing while syncing updated Exit REALITY parameters into dependent Entry Trunks. `modules/recovery.py` SHALL register `cascade_add`, `cascade_remove`, and `cascade_reapply` journal operations.

#### Scenario: Node reapply backfills geodata and cascade reapply reconciles Entry routing
- **WHEN** `node reapply <entry_name>` runs on an Entry node followed by `cascade reapply <id>` (or all Cascades on that Entry)
- **THEN** `node reapply` delivers/verifies pinned `geosite.dat`/`geoip.dat` without mutating Panel Cascade state, and `cascade reapply` reconciles `BLOCK`-first rules, scoped bypass, `exit_dial_address`, and Trunk REALITY keys from `state.json`.

#### Scenario: Recovery preserves the access boundary
- **WHEN** установку обновляют, восстанавливают, откатывают или повторно применяют её конфигурацию
- **THEN** у каждого входа сохраняются режим, назначения и метки, включая снятые. У защищённых связей без `access_mode` сохраняются персональные запреты, у общих — постоянные правила без снимка пользователей. Неизвестный режим или конфликт режимов одного входа останавливает запись.
