# Lifecycle management delta

## ADDED Requirements

### Requirement: Interactive Cascade menu guides connection and recipient selection
Пункт интерактивного меню `cascade add` SHALL предлагать выбор набора подключений каскадных нод и получателя: `default-user` по умолчанию (`[Y/n]`) либо клиентскую внутреннюю группу без служебных групп магистрали, выполнять автоматическую проверку маршрута и напоминать о `cascade reapply` после ручных правок в Панели. Список групп и `defaultUserId` SHALL получаться через read-only helper.

#### Scenario: Menu cascade add grants default-user by default with chosen connections
- **WHEN** оператор выбирает в интерактивном меню `cascade` -> `add`, указывает входную и выходную ноды, выбирает набор подключений и подтверждает выдачу доступа `default-user` (`[Y/n]`)
- **THEN** скрипт передаёт в `cascade add` проверенный числовой идентификатор `default-user` (`--default-user-id`), выполняет автоматическую проверку маршрута и фиксирует каскад с непустым `compiled_member_ids`.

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
- **THEN** интерфейс выводит краткое напоминание о том, что после ручного изменения пользователей или групп в веб-интерфейсе Панели необходимо выполнить `cascade reapply`.
