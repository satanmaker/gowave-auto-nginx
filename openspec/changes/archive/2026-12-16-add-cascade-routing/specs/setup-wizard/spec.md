# Spec Delta

## ADDED Requirements

### Requirement: Setup Wizard configures optional M x N Cascade routing cleanly
После настройки нод Мастер настройки SHALL позволять интерактивно добавить 1..N каскадов, выбирая локальный или удалённый вход и отдельный выход. Состав по умолчанию — `cascade+direct-exit`; доступны обход и свои правила. Применение идёт через API Панели без сохранения временных ключей SSH. Без терминала Мастер настройки не задаёт интерактивных вопросов.

#### Scenario: Choosing the local Entry shows a warning without blocking
- **WHEN** оператор выбирает входную ноду на сервере Панели
- **THEN** Мастер настройки показывает предупреждение из `cascade-routing` и позволяет продолжить настройку.

#### Scenario: Recommended defaults and review of effective route permissions
- **WHEN** the operator enables one or more Cascades in the Setup Wizard
- **THEN** по умолчанию выбран `cascade+direct-exit` без прямого входа. В `custom` прямой вход и прямой выход выбираются независимо. Выбранные пути добавляют права и записи только соответствующей группе; перед применением установщик показывает все пары и итоговые права с учётом пересечения групп.

#### Scenario: Non-terminal and secret-free draft behavior without SSH handoff hacks
- **WHEN** a draft containing planned Cascade answers is saved/resumed via `modules/deployment_state.py` or fed from a non-terminal stream (`! -t 0`), or when `cascade add` runs after `node add`
- **THEN** черновик хранит параметры каскада без секретов и `vlessUuid`; прежние черновики без каскадов читаются с исходной контрольной суммой. Неинтерактивный запуск не ждёт ввода, а `node add` отзывает временный ключ SSH до запуска `cascade add`.
